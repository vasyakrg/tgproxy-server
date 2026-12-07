package notify

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"time"
)

const (
	defaultMTProtoDCDownAfter  = time.Minute
	defaultMTProtoOverloadFrac = 0.9
	defaultMTProtoOverloadFor  = 5 * time.Minute
	// Квота полосы WEB-прокси: тревога после 3 минут непрерывного шейпинга,
	// отбой — после 5 минут без отложенных фрагментов.
	defaultWebProxyThrottleFor   = 3 * time.Minute
	defaultWebProxyThrottleClear = 5 * time.Minute
)

// MTProtoAgent — capable-агент (с поддержкой MTProto) и состояние его DC.
type MTProtoAgent struct {
	ID string
	// DCUp — доступность DC по результатам probe агента (dc → up). Отсутствие
	// записи = DC агентом не проверялся, «упавшим» не считается.
	DCUp map[int]bool
}

// MTProtoSnapshot — снимок состояния MTProto для ObserveMTProto (wiring вызывает периодически).
type MTProtoSnapshot struct {
	Enabled     bool           // MTProto включён
	Agents      []MTProtoAgent // только capable-агенты (up и с capability)
	ActiveConns int            // активные клиентские соединения
	MaxConns    int            // глобальный лимит; <= 0 → правило overload выключено
	// WebProxyQuota — квота полосы секрета включена (web_proxy.secret_rate_bps > 0).
	WebProxyQuota bool
	// WebProxyThrottleIn/Out — монотонные счётчики DATA-фрагментов, отложенных
	// квотой полосы с начала процесса (webproxy.Handler.ThrottleSnapshot).
	WebProxyThrottleIn  uint64
	WebProxyThrottleOut uint64
}

type mtprotoState struct {
	dcDownSince map[int]time.Time
	dcFiring    map[int]bool
	overSince   time.Time
	// Квота полосы WEB-прокси: счётчики предыдущего опроса, начало текущей
	// серии троттлинга и последний момент, когда фрагменты откладывались.
	throttleSince  time.Time
	throttleLast   time.Time
	throttleIn     uint64
	throttleOut    uint64
	throttleRunIn  uint64
	throttleRunOut uint64
}

func mtprotoDCKey(dc int) string {
	return AlertKey(MTProtoDCUnreachable, "dc"+strconv.Itoa(dc))
}

// ObserveMTProto применяет правила MTProto-алертов к снимку:
//   - mtproto_dc_unreachable (ключ по DC): DC down на всех capable-агентах дольше 1 мин;
//     resolved, когда DC поднялся хотя бы на одном;
//   - mtproto_no_capable_agents: MTProto включён, capable-агентов 0;
//   - mtproto_overload: ActiveConns > 90% MaxConns непрерывно 5 мин;
//   - mtproto_webproxy_throttle: квота полосы секрета (secret_rate_bps)
//     откладывает DATA дольше 3 мин; resolved — 5 мин без отложенных
//     фрагментов, при выключенной квоте или MTProto.
//
// При Enabled=false все состояния сбрасываются (resolved).
func (e *Evaluator) ObserveMTProto(ctx context.Context, s MTProtoSnapshot) {
	now := e.o.Clock()
	e.mu.Lock()
	defer e.mu.Unlock()
	st := &e.mtp
	if st.dcDownSince == nil {
		st.dcDownSince = map[int]time.Time{}
		st.dcFiring = map[int]bool{}
	}

	down := map[int]bool{}
	if s.Enabled {
		down = dcsDownEverywhere(s.Agents)
	}
	for dc := range st.dcDownSince {
		if !down[dc] {
			delete(st.dcDownSince, dc)
		}
	}
	dcs := make([]int, 0, len(down))
	for dc := range down {
		dcs = append(dcs, dc)
		if _, ok := st.dcDownSince[dc]; !ok {
			st.dcDownSince[dc] = now
		}
	}
	slices.Sort(dcs)
	for _, dc := range dcs {
		if now.Sub(st.dcDownSince[dc]) > defaultMTProtoDCDownAfter {
			st.dcFiring[dc] = true
			e.fire(ctx, Alert{
				Type: MTProtoDCUnreachable, Key: mtprotoDCKey(dc), Severity: SeverityCritical,
				Title: fmt.Sprintf("MTProto: DC%d недоступен", dc),
				Text:  fmt.Sprintf("DC%d не отвечает ни на одном агенте с поддержкой MTProto (агентов: %d).", dc, len(s.Agents)),
			})
		}
	}
	for dc := range st.dcFiring {
		if !down[dc] {
			delete(st.dcFiring, dc)
			e.resolve(ctx, mtprotoDCKey(dc))
		}
	}

	e.set(ctx, s.Enabled && len(s.Agents) == 0, Alert{
		Type: MTProtoNoCapableAgents, Severity: SeverityCritical,
		Title: "MTProto: нет агентов с поддержкой",
		Text:  "MTProto включён, но ни один доступный агент не умеет его обслуживать.",
	})

	over := s.Enabled && s.MaxConns > 0 && float64(s.ActiveConns) > defaultMTProtoOverloadFrac*float64(s.MaxConns)
	switch {
	case !over:
		st.overSince = time.Time{}
		e.resolve(ctx, string(MTProtoOverload))
	default:
		if st.overSince.IsZero() {
			st.overSince = now
		}
		if now.Sub(st.overSince) >= defaultMTProtoOverloadFor {
			e.fire(ctx, Alert{
				Type: MTProtoOverload, Severity: SeverityWarning,
				Title: "MTProto: перегрузка по соединениям",
				Text:  fmt.Sprintf("Активных соединений: %d из %d (>90%% дольше 5 минут).", s.ActiveConns, s.MaxConns),
			})
		}
	}

	e.observeWebProxyThrottle(ctx, st, now, s)
}

// observeWebProxyThrottle применяет правило квоты полосы WEB-прокси. Тревога —
// не разовый всплеск, а серия: фрагменты откладываются снова и снова не меньше
// defaultWebProxyThrottleFor; отбой — defaultWebProxyThrottleClear без них, а
// также при выключенной квоте или MTProto.
func (e *Evaluator) observeWebProxyThrottle(ctx context.Context, st *mtprotoState, now time.Time, s MTProtoSnapshot) {
	if !s.Enabled || !s.WebProxyQuota {
		st.throttleSince, st.throttleLast = time.Time{}, time.Time{}
		st.throttleRunIn, st.throttleRunOut = 0, 0
		st.throttleIn, st.throttleOut = s.WebProxyThrottleIn, s.WebProxyThrottleOut
		e.resolve(ctx, string(MTProtoWebProxyThrottle))
		return
	}
	if s.WebProxyThrottleIn < st.throttleIn || s.WebProxyThrottleOut < st.throttleOut {
		// Счётчики процесса сброшены (рестарт): начинаем серию заново, иначе
		// отрицательная дельта стала бы огромным «всплеском».
		st.throttleSince, st.throttleLast = time.Time{}, time.Time{}
		st.throttleRunIn, st.throttleRunOut = 0, 0
		st.throttleIn, st.throttleOut = s.WebProxyThrottleIn, s.WebProxyThrottleOut
		return
	}
	if dIn, dOut := s.WebProxyThrottleIn-st.throttleIn, s.WebProxyThrottleOut-st.throttleOut; dIn > 0 || dOut > 0 {
		if st.throttleSince.IsZero() {
			st.throttleSince = now
		}
		st.throttleLast = now
		st.throttleRunIn += dIn
		st.throttleRunOut += dOut
	}
	st.throttleIn, st.throttleOut = s.WebProxyThrottleIn, s.WebProxyThrottleOut

	if !st.throttleLast.IsZero() && now.Sub(st.throttleLast) >= defaultWebProxyThrottleClear {
		st.throttleSince, st.throttleLast = time.Time{}, time.Time{}
		st.throttleRunIn, st.throttleRunOut = 0, 0
		e.resolve(ctx, string(MTProtoWebProxyThrottle))
		return
	}
	if st.throttleSince.IsZero() || now.Sub(st.throttleSince) < defaultWebProxyThrottleFor {
		return
	}
	span := now.Sub(st.throttleSince)
	e.fire(ctx, Alert{
		Type: MTProtoWebProxyThrottle, Severity: SeverityWarning,
		Title: "WEB-прокси: квота полосы душит трафик",
		Text: fmt.Sprintf("Квота полосы секрета упирается в предел %s: отложено %d фрагментов вверх и %d вниз (%.1f/с). Проверьте mtproto.web_proxy.secret_rate_bps и tgp_webproxy_bytes_total.",
			span.Round(time.Second), st.throttleRunIn, st.throttleRunOut,
			float64(st.throttleRunIn+st.throttleRunOut)/span.Seconds()),
	})
}

// dcsDownEverywhere — DC, помеченные down на всех capable-агентах (и хотя бы
// один агент его проверил). Агент без записи по DC голоса не имеет, но и не «спасает» DC.
func dcsDownEverywhere(ags []MTProtoAgent) map[int]bool {
	out := map[int]bool{}
	if len(ags) == 0 {
		return out
	}
	seen := map[int]bool{}
	for _, a := range ags {
		for dc := range a.DCUp {
			seen[dc] = true
		}
	}
	for dc := range seen {
		allDown := true
		for _, a := range ags {
			if up, ok := a.DCUp[dc]; ok && up {
				allDown = false
				break
			}
		}
		if allDown {
			out[dc] = true
		}
	}
	return out
}

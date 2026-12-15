package jscript

import (
	"math"
	"time"
)

// The simulated clock starts at a fixed date (the one the VBA runtime
// uses for Now) and moves only when the script waits or reads it, so that
// a report does not depend on when the analysis ran and a loop that waits
// for time to pass ends.
var simEpochMs = float64(time.Date(2026, 1, 15, 9, 30, 0, 0, time.UTC).UnixMilli())

// clockStep is how far each reading of the clock moves it.
const clockStep = 16

func (rt *Interp) now() float64 {
	rt.clock += clockStep
	return simEpochMs + rt.clock
}

func dateTime(ms float64) (time.Time, bool) {
	if math.IsNaN(ms) || math.IsInf(ms, 0) || math.Abs(ms) > 8.64e15 {
		return time.Time{}, false
	}
	return time.UnixMilli(int64(ms)).UTC(), true
}

var dateLayouts = []string{
	time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02", "Mon Jan 2 15:04:05 MST 2006", "Mon Jan 2 15:04:05 UTC-0700 2006",
	"Mon, 02 Jan 2006 15:04:05 MST", "Mon, 2 Jan 2006 15:04:05 MST", "January 2, 2006 15:04:05", "January 2, 2006",
	"Jan 2, 2006 15:04:05", "Jan 2, 2006", "1/2/2006 15:04:05", "1/2/2006", "2006/01/02 15:04:05", "2006/01/02",
	"2 January 2006", "2 Jan 2006", "Mon Jan 02 2006 15:04:05 GMT-0700",
}

func parseDate(s string) float64 {
	for _, l := range dateLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return float64(t.UnixMilli())
		}
	}
	return math.NaN()
}

// makeDate builds a time value from year, month... components.
func (rt *Interp) makeDate(args []Value) float64 {
	c := [7]float64{1970, 0, 1, 0, 0, 0, 0}
	for i := 0; i < len(args) && i < 7; i++ {
		c[i] = toInteger(rt.toNum(args[i]))
		if math.IsNaN(rt.toNum(args[i])) || math.Abs(c[i]) > 1e9 {
			return math.NaN()
		}
	}
	if c[0] >= 0 && c[0] <= 99 {
		c[0] += 1900
	}
	t := time.Date(int(c[0]), time.Month(int(c[1])+1), int(c[2]), int(c[3]), int(c[4]), int(c[5]), int(c[6])*1e6, time.UTC)
	return float64(t.UnixMilli())
}

func (rt *Interp) setupDate() {
	p := rt.dateProto
	mk := func(rt *Interp, args []Value) Value {
		d := &Object{class: "Date", proto: rt.dateProto}
		switch {
		case len(args) == 0:
			d.prim = rt.now()
		case len(args) == 1:
			v := args[0]
			if o, ok := v.(*Object); ok {
				if o.class == "Date" {
					v = o.prim
				} else {
					v = rt.toPrimitive(o, "")
				}
			}
			if isString(v) {
				d.prim = parseDate(toGo(v))
			} else {
				d.prim = rt.toNum(v)
			}
		default:
			d.prim = rt.makeDate(args)
		}
		return d
	}
	c := rt.ctor("Date", 7, p, func(rt *Interp, this Value, args []Value) Value {
		return rt.dateString(rt.now(), "full")
	}, mk)
	rt.method(c, "now", 0, func(rt *Interp, this Value, args []Value) Value { return rt.now() })
	rt.method(c, "parse", 1, func(rt *Interp, this Value, args []Value) Value { return parseDate(rt.toText(arg(args, 0))) })
	rt.method(c, "UTC", 7, func(rt *Interp, this Value, args []Value) Value { return rt.makeDate(args) })

	ms := func(this Value) float64 {
		if o, ok := this.(*Object); ok && o.class == "Date" {
			if f, ok := o.prim.(float64); ok {
				return f
			}
		}
		return math.NaN()
	}
	rt.method(p, "getTime", 0, func(rt *Interp, this Value, args []Value) Value { return ms(this) })
	rt.method(p, "valueOf", 0, func(rt *Interp, this Value, args []Value) Value { return ms(this) })
	rt.method(p, "getTimezoneOffset", 0, func(rt *Interp, this Value, args []Value) Value { return 0.0 })
	rt.method(p, "getVarDate", 0, func(rt *Interp, this Value, args []Value) Value { return rt.dateString(ms(this), "locale") })
	rt.method(p, "setTime", 1, func(rt *Interp, this Value, args []Value) Value {
		if o, ok := this.(*Object); ok && o.class == "Date" {
			o.prim = rt.toNum(arg(args, 0))
			return o.prim
		}
		return math.NaN()
	})
	getters := map[string]func(t time.Time) int{
		"FullYear": func(t time.Time) int { return t.Year() }, "Month": func(t time.Time) int { return int(t.Month()) - 1 },
		"Date": func(t time.Time) int { return t.Day() }, "Day": func(t time.Time) int { return int(t.Weekday()) },
		"Hours": func(t time.Time) int { return t.Hour() }, "Minutes": func(t time.Time) int { return t.Minute() },
		"Seconds": func(t time.Time) int { return t.Second() }, "Milliseconds": func(t time.Time) int { return t.Nanosecond() / 1e6 },
	}
	for name, get := range getters {
		get := get
		fn := func(rt *Interp, this Value, args []Value) Value {
			t, ok := dateTime(ms(this))
			if !ok {
				return math.NaN()
			}
			return float64(get(t))
		}
		rt.method(p, "get"+name, 0, fn)
		rt.method(p, "getUTC"+name, 0, fn)
	}
	rt.method(p, "getYear", 0, func(rt *Interp, this Value, args []Value) Value {
		t, ok := dateTime(ms(this))
		if !ok {
			return math.NaN()
		}
		return float64(t.Year())
	})
	// Setters rebuild the date from its components with one replaced.
	setters := map[string]int{"FullYear": 0, "Month": 1, "Date": 2, "Hours": 3, "Minutes": 4, "Seconds": 5, "Milliseconds": 6}
	for name, field := range setters {
		field := field
		fn := func(rt *Interp, this Value, args []Value) Value {
			o, ok := this.(*Object)
			t, valid := dateTime(ms(this))
			if !ok || o.class != "Date" {
				return math.NaN()
			}
			if !valid {
				t = time.Unix(0, 0).UTC()
			}
			c := []Value{float64(t.Year()), float64(t.Month() - 1), float64(t.Day()), float64(t.Hour()), float64(t.Minute()), float64(t.Second()), float64(t.Nanosecond() / 1e6)}
			for i := 0; i < len(args) && field+i < 7; i++ {
				c[field+i] = args[i]
			}
			o.prim = rt.makeDate(c)
			return o.prim
		}
		rt.method(p, "set"+name, 1, fn)
		rt.method(p, "setUTC"+name, 1, fn)
	}
	for name, style := range map[string]string{"toString": "full", "toUTCString": "utc", "toGMTString": "utc", "toISOString": "iso", "toJSON": "iso",
		"toLocaleString": "locale", "toDateString": "date", "toLocaleDateString": "ldate", "toTimeString": "time", "toLocaleTimeString": "ltime"} {
		style := style
		rt.method(p, name, 0, func(rt *Interp, this Value, args []Value) Value { return rt.dateString(ms(this), style) })
	}
}

func (rt *Interp) dateString(ms float64, style string) Value {
	t, ok := dateTime(ms)
	if !ok {
		return "NaN"
	}
	switch style {
	case "utc":
		return t.Format("Mon, 2 Jan 2006 15:04:05 UTC")
	case "iso":
		return t.Format("2006-01-02T15:04:05.000Z")
	case "locale":
		return t.Format("1/2/2006 3:04:05 PM")
	case "date":
		return t.Format("Mon Jan 2 2006")
	case "ldate":
		return t.Format("1/2/2006")
	case "time":
		return t.Format("15:04:05 UTC")
	case "ltime":
		return t.Format("3:04:05 PM")
	}
	return t.Format("Mon Jan 2 15:04:05 UTC 2006")
}

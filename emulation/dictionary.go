package emulation

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/debugactiveprocess/MaldocTrace/vba/runtime"
)

// dictionary simulates Scripting.Dictionary: an insertion-ordered map whose
// keys keep their type ("1" and 1 are different keys) and are compared
// without case when CompareMode is 1 (TextCompare). Object keys are compared
// by identity.
type dictionary struct {
	compareText bool
	keys        []runtime.Value
	items       []runtime.Value
	index       map[string]int
}

func newDictionary() *dictionary { return &dictionary{index: map[string]int{}} }

func (d *dictionary) TypeName() string { return "Dictionary" }

func (d *dictionary) norm(k runtime.Value) string {
	switch k.Kind {
	case runtime.KindString:
		if d.compareText {
			return "s:" + strings.ToLower(k.Str)
		}
		return "s:" + k.Str
	case runtime.KindInt, runtime.KindFloat, runtime.KindBool:
		f, _ := k.CoerceFloat()
		return "n:" + strconv.FormatFloat(f, 'g', -1, 64)
	case runtime.KindObject:
		return fmt.Sprintf("o:%p", k.Obj)
	case runtime.KindEmpty:
		return "e:"
	}
	return "x:" + k.CoerceString()
}

func (d *dictionary) find(k runtime.Value) (int, bool) {
	i, ok := d.index[d.norm(k)]
	return i, ok
}

func (d *dictionary) put(k, v runtime.Value) {
	if i, ok := d.find(k); ok {
		d.items[i] = v
		return
	}
	d.index[d.norm(k)] = len(d.keys)
	d.keys = append(d.keys, k)
	d.items = append(d.items, v)
}

func (d *dictionary) remove(k runtime.Value) {
	i, ok := d.find(k)
	if !ok {
		return
	}
	d.keys = append(d.keys[:i], d.keys[i+1:]...)
	d.items = append(d.items[:i], d.items[i+1:]...)
	d.reindex()
}

func (d *dictionary) reindex() {
	d.index = make(map[string]int, len(d.keys))
	for i, k := range d.keys {
		d.index[d.norm(k)] = i
	}
}

func (d *dictionary) Get(name string) runtime.Value {
	switch strings.ToLower(name) {
	case "count":
		return runtime.VInt(int64(len(d.keys)))
	case "keys":
		return runtime.VArray(append([]runtime.Value(nil), d.keys...))
	case "items":
		return runtime.VArray(append([]runtime.Value(nil), d.items...))
	case "comparemode":
		if d.compareText {
			return runtime.VInt(1)
		}
		return runtime.VInt(0)
	case "_items":
		// For Each over a Dictionary enumerates its keys.
		return runtime.VArray(append([]runtime.Value(nil), d.keys...))
	}
	return runtime.VEmpty
}

func (d *dictionary) Set(name string, v runtime.Value) {
	if strings.EqualFold(name, "comparemode") {
		n, _ := v.CoerceInt()
		d.compareText = n == 1
		d.reindex()
	}
}

func (d *dictionary) SetIndexed(args []runtime.Value, v runtime.Value) {
	if len(args) > 0 {
		d.put(args[0], v)
	}
}

func (d *dictionary) Call(name string, args []runtime.Value) runtime.Value {
	arg := func(i int) runtime.Value {
		if i < len(args) {
			return args[i]
		}
		return runtime.VEmpty
	}
	switch strings.ToLower(name) {
	case "", "item":
		if len(args) == 0 {
			return runtime.NewUnknown("Dictionary.Item without a key")
		}
		if i, ok := d.find(args[0]); ok {
			return d.items[i]
		}
		// Reading a missing key adds it with an Empty item, as VBScript does.
		d.put(args[0], runtime.VEmpty)
		return runtime.VEmpty
	case "add":
		d.put(arg(0), arg(1))
		return runtime.VEmpty
	case "exists":
		_, ok := d.find(arg(0))
		return runtime.VBool(ok)
	case "remove":
		d.remove(arg(0))
		return runtime.VEmpty
	case "removeall":
		d.keys, d.items = nil, nil
		d.index = map[string]int{}
		return runtime.VEmpty
	case "keys", "items", "count":
		return d.Get(name)
	case "key":
		// d.Key(old) = new is an assignment; as a call it has no value.
		return runtime.VEmpty
	}
	return runtime.NewUnknown("unsupported method Dictionary." + name)
}

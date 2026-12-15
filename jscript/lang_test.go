package jscript

import (
	"strings"
	"testing"

	"github.com/debugactiveprocess/MaldocTrace/vba/runtime"
)

// run evaluates a script and returns the text of its last expression.
func run(t *testing.T, src string) (string, *Interp) {
	t.Helper()
	rt := New(nil, runtime.Limits{MaxSteps: 2000000})
	v := rt.Run(Parse(src))
	return rt.toText(v), rt
}

type scriptCase struct{ src, want string }

func check(t *testing.T, cases []scriptCase) {
	t.Helper()
	for _, c := range cases {
		got, rt := run(t, c.src)
		if got != c.want {
			t.Errorf("%s\n  got  %q\n  want %q\n  notes %v", c.src, got, c.want, rt.Notes())
		}
	}
}

func TestOperators(t *testing.T) {
	check(t, []scriptCase{
		{`1 + 2 * 3`, "7"},
		{`(1 + 2) * 3`, "9"},
		{`"1" + 2`, "12"},
		{`"3" * "4"`, "12"},
		{`1 + "2" - 1`, "11"},
		{`7 % 3`, "1"},
		{`-7 % 3`, "-1"},
		{`1 / 0`, "Infinity"},
		{`0 / 0`, "NaN"},
		{`5 >> 1`, "2"},
		{`-5 >>> 28`, "15"},
		{`1 << 31`, "-2147483648"},
		{`0xFF ^ 0x0F`, "240"},
		{`~5`, "-6"},
		{`6 & 3 | 8`, "10"},
		{`!0 + !1`, "1"},
		{`typeof undefined + typeof null + typeof 1 + typeof "" + typeof {} + typeof function(){}`, "undefinedobjectnumberstringobjectfunction"},
		{`typeof notDefined`, "undefined"},
		{`null == undefined`, "true"},
		{`null === undefined`, "false"},
		{`"1" == 1`, "true"},
		{`"1" === 1`, "false"},
		{`0 == ""`, "true"},
		{`NaN == NaN`, "false"},
		{`[1,2] == "1,2"`, "true"},
		{`"b" > "a"`, "true"},
		{`"10" < "9"`, "true"},
		{`"10" < 9`, "false"},
		{`1 < 2 ? "y" : "n"`, "y"},
		{`var a = 1, b; b = (a++, a + 10); b`, "12"},
		{`var a = 5; a += 2; a *= 3; a -= 1; a /= 4; a`, "5"},
		{`var a = 5; a <<= 2; a |= 1; a &= 0x1D; a ^= 1; a >>= 1; a %= 7; a`, "3"},
		{`var i = 1; var j = i++ + ++i; j + "," + i`, "4,3"},
		{`var i = 1; i-- - --i`, "2"},
		{`0 || "x"`, "x"},
		{`1 && "y"`, "y"},
		{`null && boom()`, "null"},
		{`"a" in {a: 1}`, "true"},
		{`[] instanceof Array`, "true"},
		{`void 0`, "undefined"},
		{`var o = {a: 1}; delete o.a; "a" in o`, "false"},
		{`0.1 + 0.2`, "0.30000000000000004"},
		{`1e21 + 1`, "1e+21"},
		{`1/3`, "0.3333333333333333"},
		{`123456789012345680000 + ""`, "123456789012345680000"},
		{`0.000001 + ""`, "0.000001"},
		{`1e-7 + ""`, "1e-7"},
		{`010 + 0x10`, "24"},
		{`"\x41B\103\n".length`, "4"},
		{`+"  12  " + +"0x1f" + +"" + +true`, "44"},
		{`+"1e3"`, "1000"},
		{`+"abc"`, "NaN"},
		{`2 + 3 + "x" + 2 + 3`, "5x23"},
	})
}

func TestStatements(t *testing.T) {
	check(t, []scriptCase{
		{`var s = 0; for (var i = 0; i < 10; i++) { if (i == 3) continue; if (i == 6) break; s += i; } s`, "12"},
		{`var s = ""; for (var k in {a: 1, b: 2, c: 3}) s += k; s`, "abc"},
		{`var s = ""; for (var k in [7, 8, 9]) s += k; s`, "012"},
		{`var i = 0; while (i < 5) i++; i`, "5"},
		{`var i = 0; do { i += 2 } while (i < 5); i`, "6"},
		{`var r = ""; outer: for (var i = 0; i < 3; i++) { for (var j = 0; j < 3; j++) { if (j == 1) continue outer; if (i == 2) break outer; r += i + "" + j + " "; } } r`, "00 10 "},
		{`var r = ""; switch (2) { case 1: r += "a"; case 2: r += "b"; case 3: r += "c"; break; default: r += "d" } r`, "bc"},
		{`var r = ""; switch ("x") { case 1: r += "a"; break; default: r += "d"; case 2: r += "b" } r`, "db"},
		{`var r = ""; try { throw "boom" } catch (e) { r += e } finally { r += "!" } r`, "boom!"},
		{`var r = ""; try { try { throw new Error("in") } finally { r += "f" } } catch (e) { r += e.message } r`, "fin"},
		{`function f() { try { return "a" } finally { g = "side" } } var g; f() + g`, "aside"},
		{`function f() { for (;;) { try { return 1 } finally { break } } return 2 } f()`, "2"},
		{`var r; try { null.x } catch (e) { r = e instanceof TypeError } r`, "true"},
		{`var r; try { undefinedFn() } catch (e) { r = e.name + (e.number & 0xFFFF) } r`, "ReferenceError5009"},
		{`var r; try { throw {code: 7} } catch (e) { r = e.code } r`, "7"},
		{`var o = {a: 1, b: 2}; var r; with (o) { r = a + b; a = 10 } r + o.a`, "13"},
		{`var a = 1
var b = 2
a + b`, "3"},
		{`var a = 1; var b = a
++a
b + "," + a`, "1,2"},
		{`function f() { return
1 } f()`, "undefined"},
		{`if (0) x = 1; else if (1) x = 2; else x = 3; x`, "2"},
		{`var x = 0; if (x) ; x = 5; x`, "5"},
		{`a: { b: { break a; } }; 1`, "1"},
		{`var s = ""; for (var i = 0, j = 10; i < j; i += 3, j -= 3) s += i + ":" + j + " "; s`, "0:10 3:7 "},
		{`var x = 5; { var x = 6 } x`, "6"},
		{`var n = 0; for (var k in null) n++; for (k in undefined) n++; n`, "0"},
	})
}

func TestFunctions(t *testing.T) {
	check(t, []scriptCase{
		{`f(); function f() { return hoisted } var hoisted = 1; typeof f() + f()`, "number1"},
		{`typeof v; var v = 1; function g() { return typeof w; var w = 2 } g()`, "undefined"},
		{`function mk() { var n = 0; return function () { return ++n } } var c = mk(); c(); c(); c()`, "3"},
		{`function f(a, b) { return arguments.length + ":" + a + ":" + b + ":" + arguments[2] } f(1, 2, 3)`, "3:1:2:3"},
		{`function fact(n) { return n < 2 ? 1 : n * fact(n - 1) } fact(10)`, "3628800"},
		{`var f = function g(n) { return n ? g(n - 1) + 1 : 0 }; f(5) + typeof g`, "5undefined"},
		{`function P(x) { this.x = x } P.prototype.get = function () { return this.x * 2 }; new P(21).get()`, "42"},
		{`function A() {} function B() {} B.prototype = new A(); var b = new B(); (b instanceof A) + "," + (b instanceof B) + "," + (b.constructor === A)`, "true,true,true"},
		{`function C() { return {v: 1} } new C().v`, "1"},
		{`var o = {n: 3, f: function () { return this.n }}; var g = o.f; o.f() + "," + typeof g()`, "3,undefined"},
		{`function f() { return this.v } f.call({v: 1}) + f.apply({v: 2}, []) + f.bind({v: 3})()`, "6"},
		{`function add(a, b, c) { return a + b + c } add.bind(null, 1, 2)(3) + add.apply(null, [1, 1, 1]) + add.call(null, 1, 2, 3)`, "15"},
		{`(function () { return typeof this })()`, "object"},
		{`var x = "g"; function f() { var x = "l"; return eval("x") } f()`, "l"},
		{`var x = "g"; function f() { var x = "l"; var e = eval; return e("x") } f()`, "g"},
		{`eval("var q = 4; q * 2") + q`, "12"},
		{`new Function("a", "b", "return a * b")(6, 7)`, "42"},
		{`Function("return 5")()`, "5"},
		{`var f = new Function("a, b", "c", "return a + b + c"); f(1, 2, 3) + f.length`, "9"},
		{`(function (a, b) {}).length`, "2"},
		{`function f() {} f.toString().indexOf("function f") == 0`, "true"},
		{`var o = {}; o.f = function () { return arguments.callee === o.f }; o.f()`, "true"},
		{`var a = []; for (var i = 0; i < 3; i++) a.push(function () { return i }); a[0]() + a[2]()`, "6"},
		{`function f(n) { return n > 0 ? f(n - 1) : "done" } f(150)`, "done"},
		{`var r; try { (function f() { f() })() } catch (e) { r = "caught" } r`, "caught"},
		{`var o = {valueOf: function () { return 4 }, toString: function () { return "s" }}; o * 2 + "" + o + String(o)`, "84s"},
		{`this.gv = 3; gv + this.gv`, "6"},
		{`function f() { imp = 7 } f(); imp`, "7"},
		{`var f = (a, b) => a + b; const g = x => { return x * 2 }; let h = () => 1; f(1, 2) + g(3) + h()`, "10"},
		{"var n = 3; `a${n + 1}b`", "a4b"},
	})
}

func TestObjectsAndArrays(t *testing.T) {
	check(t, []scriptCase{
		{`var o = {a: 1, "b c": 2, 3: 4}; o.a + o["b c"] + o[3]`, "7"},
		{`var o = {}; o.x = 1; o["y"] = 2; var k = []; for (var p in o) k.push(p); k.join()`, "x,y"},
		{`var o = {a: 1}; o.hasOwnProperty("a") + "," + o.hasOwnProperty("toString") + "," + ("toString" in o)`, "true,false,true"},
		{`Object.keys({x: 1, y: 2}).join("")`, "xy"},
		{`({}).toString() + Object.prototype.toString.call([]) + Object.prototype.toString.call(new Date(0))`, "[object Object][object Array][object Date]"},
		{`var a = [1, 2, 3]; a.length = 1; a[3] = 9; a.length + ":" + a.join("-")`, "4:1---9"},
		{`var a = []; a[2] = 1; a.length + "," + (1 in a) + "," + typeof a[0]`, "3,false,undefined"},
		{`var a = [1, 2]; a.x = 5; var s = ""; for (var k in a) s += k; s`, "01x"},
		{`[1, [2, [3, 4]]].toString()`, "1,2,3,4"},
		{`[,1,,2].length + [1,2,].length`, "6"},
		{`var a = [3, 1, 2]; a.sort(); a.reverse(); a.join("")`, "321"},
		{`[10, 9, 1].sort().join()`, "1,10,9"},
		{`[10, 9, 1].sort(function (a, b) { return a - b }).join()`, "1,9,10"},
		{`var a = [1, 2, 3, 4, 5]; a.splice(1, 2, "x", "y", "z").join("") + a.join("")`, "231xyz45"},
		{`var a = [1, 2, 3]; a.push(4, 5) + "" + a.pop() + a.shift() + a.unshift(0) + a.join("")`, "55140234"},
		{`[1, 2, 3].concat(4, [5, 6]).slice(-4, -1).join("")`, "345"},
		{`[1, 2, 3, 2].indexOf(2) + "" + [1, 2, 3, 2].lastIndexOf(2) + [1].indexOf(5)`, "13-1"},
		{`[1, 2, 3].map(function (x) { return x * 2 }).filter(function (x) { return x > 2 }).join()`, "4,6"},
		{`var s = 0; [1, 2, 3].forEach(function (x, i) { s += x * i }); s`, "8"},
		{`[1, 2, 3].reduce(function (a, b) { return a + b }) + [1, 2, 3].reduce(function (a, b) { return a + b }, 10) + [["a"], ["b"]].reduceRight(function (a, b) { return a.concat(b) }).join("")`, "22ba"},
		{`[1, 2, 3].some(function (x) { return x > 2 }) + "," + [1, 2, 3].every(function (x) { return x > 2 })`, "true,false"},
		{`Array.isArray([]) + "," + Array.isArray({length: 0})`, "true,false"},
		{`new Array(3).length + new Array(1, 2).length + Array(2).join("x")`, "5x"},
		{`var a = ["a", "b"]; a["1"] + a[1.0] + a["01"]`, "bbundefined"},
		{`var o = {f: function () { return 1 }}; o["f"]()`, "1"},
		{`var a = [1, 2, 3]; var m = a.length; while (m--) a.push(a.shift()); a.join("")`, "123"},
		{`String([null, undefined, 1])`, ",,1"},
		{`var o = {get: 1, set: 2, "if": 3, new: 4}; o.get + o.set + o["if"] + o.new`, "10"},
		{`var a = "x", o = {a, f() { return 2 }}; o.a + o.f()`, "x2"},
		{`Object.create({p: 1}).p`, "1"},
	})
}

func TestStrings(t *testing.T) {
	check(t, []scriptCase{
		{`"abc".length + "abc".charAt(1) + "abc".charCodeAt(2) + "abc"[0]`, "3b99a"},
		{`String.fromCharCode(72, 105) + String.fromCharCode(0x263A).length`, "Hi1"},
		{`String.fromCharCode(0x10041).charCodeAt(0)`, "65"},
		{`"é".charCodeAt(0) + "," + "€".charCodeAt(0) + "," + "😀".length`, "233,8364,2"},
		{`"a€b".toUpperCase().charCodeAt(1) + "," + "é".length`, "8364,1"},
		{`"hello".indexOf("l") + "" + "hello".lastIndexOf("l") + "hello".indexOf("z") + "hello".indexOf("l", 3)`, "23-13"},
		{`"hello".substring(1, 3) + "|" + "hello".substring(3, 1) + "|" + "hello".substr(-3, 2) + "|" + "hello".slice(-3, -1) + "|" + "hello".substr(1)`, "el|el|ll|ll|ello"},
		{`"a,b,,c".split(",").length + "abc".split("").join("-") + "abc".split().length + "a1b2c".split(/\d/).join("")`, "4a-b-c1abc"},
		{`"a,b,c".split(",", 2).join("")`, "ab"},
		{`"aXbXc".replace("X", "-") + "aXbXc".replace(/X/g, "-")`, "a-bXca-b-c"},
		{`"john smith".replace(/(\w+)\s(\w+)/, "$2, $1")`, "smith, john"},
		{`"abc".replace(/b/, "[$&$` + "`" + `$']")`, "a[bac]c"},
		{`"a1b22".replace(/\d+/g, function (m, i) { return "<" + m.length + "@" + i + ">" })`, "a<1@1>b<2@3>"},
		{`"x-y".replace(/(x)-(y)/, function (m, a, b) { return b + a })`, "yx"},
		{`"%41%42".replace(/%([0-9A-F]{2})/g, function (m, h) { return String.fromCharCode(parseInt(h, 16)) })`, "AB"},
		{`"The Cat".toLowerCase() + "The Cat".toUpperCase() + "  x ".trim() + "|"`, "the catTHE CATx|"},
		{`"abc".match(/b(c)/)[1] + "abcabc".match(/b/g).length + ("abc".match(/z/) === null)`, "c2true"},
		{`"abc".search(/c/) + "abc".search("z")`, "1"},
		{`"a".concat("b", 1) + "b".localeCompare("a")`, "ab11"},
		{`var s = ""; for (var i = 0; i < 1000; i++) s += "ab"; s.length`, "2000"},
		{`var s = "x"; var t = s; s += "y"; t + s`, "xxy"},
		{`"abc" < "abd"`, "true"},
		{`"A".charCodeAt() + "abc".charAt(9) + isNaN("abc".charCodeAt(9))`, "65true"},
		{`var s = new String("ab"); typeof s + s.length + (s == "ab") + (s === "ab")`, "object2truefalse"},
		{`"a-b".split("-").reverse().join("+")`, "b+a"},
		{`escape("a b+c/é€") + unescape("%41%u0042%zz")`, "a%20b+c/%E9%u20ACAB%zz"},
		{`encodeURIComponent("a b&c/é") + encodeURI("a b&c/") + decodeURIComponent("%C3%A9%20x").length`, "a%20b%26c%2F%C3%A9a%20b&c/3"},
		{`"abc".substr(1, 1) + "abcdef".substring(2) + "abc".slice(1)`, "bcdefbc"},
		{`"\x00a".length`, "2"},
		{`'it\'s' + "q\"q" + 'a\
b'`, `it'sq"qab`},
	})
}

func TestNumbersMathDate(t *testing.T) {
	check(t, []scriptCase{
		{`parseInt("42px") + parseInt("0x1F") + parseInt("11", 2) + parseInt("z", 36)`, "111"},
		{`parseInt("") + "," + parseInt("12.9") + "," + parseInt("-0x10") + "," + parseInt("08")`, "NaN,12,-16,8"},
		{`parseFloat("3.14abc") + parseFloat(".5") + parseFloat("1e2x")`, "103.64"},
		{`isNaN("x") + "," + isFinite("12") + "," + isFinite(1 / 0)`, "true,true,false"},
		{`(255).toString(16) + (255).toString(2) + (-255).toString(36) + (0.5).toString(2)`, "ff11111111-730.1"},
		{`(3.14159).toFixed(2) + (5).toFixed(1) + (1234.5678).toFixed(0)`, "3.145.01235"},
		{`Number("12") + Number("") + Number(null) + Number(true) + Number("0x10")`, "29"},
		{`Number("1 2") + "," + Number(undefined) + "," + Number([5]) + "," + Number("  ")`, "NaN,NaN,5,0"},
		{`Math.floor(-1.5) + Math.ceil(1.2) + Math.round(2.5) + Math.round(-2.5) + Math.abs(-3)`, "4"},
		{`Math.max(1, 5, 3) + Math.min(1, 5, 3) + Math.pow(2, 10) + Math.sqrt(16)`, "1034"},
		{`var r = Math.random(); r >= 0 && r < 1`, "true"},
		{`Math.max() + "," + Math.min()`, "-Infinity,Infinity"},
		{`var d = new Date(2020, 0, 15, 10, 30); d.getFullYear() + "-" + d.getMonth() + "-" + d.getDate() + " " + d.getHours() + ":" + d.getMinutes() + " " + d.getDay()`, "2020-0-15 10:30 3"},
		{`new Date(0).getTime() + new Date(86400000).getDate()`, "2"},
		{`var a = new Date().getTime(); var b = new Date().getTime(); b > a`, "true"},
		{`typeof Date.now() + (Date.now() > 1.7e12)`, "numbertrue"},
		{`var d = new Date(2020, 0, 31); d.setDate(d.getDate() + 1); d.getMonth() + "/" + d.getDate()`, "1/1"},
		{`new Date(2021, 11, 25) - new Date(2021, 11, 24)`, "86400000"},
		{`new Date("2020-03-04T05:06:07Z").getTime()`, "1583298367000"},
		{`typeof (new Date() + "")`, "string"},
		{`new Boolean(false) ? 1 : 2`, "1"},
		{`Number.MAX_VALUE > 1e308`, "true"},
		{`(25).toString(36) + (1e21).toString() + (-0).toString()`, "p1e+210"},
		{`4294967296 | 0`, "0"},
		{`4294967295 >>> 0`, "4294967295"},
		{`2147483648 | 0`, "-2147483648"},
	})
}

func TestRegExp(t *testing.T) {
	check(t, []scriptCase{
		{`/a+b/.test("caab") + "," + /^a/.test("ba") + "," + /A/i.test("a")`, "true,false,true"},
		{`var m = /(\d+)-(\d+)/.exec("x 12-34 y"); m[0] + "|" + m[1] + "|" + m[2] + "|" + m.index + "|" + m.length`, "12-34|12|34|2|3"},
		{`var re = /a/g, n = 0; while (re.exec("aXaXa")) n++; n + "," + re.lastIndex`, "3,0"},
		{`var re = /\d/g; re.exec("a1b2"); re.lastIndex`, "2"},
		{`new RegExp("a.c").test("abc") + "," + new RegExp("A", "i").source + "," + /x/gi.global`, "true,A,true"},
		{`/(a)|(b)/.exec("b")[1] === undefined`, "true"},
		{`"aBc".replace(/b/i, "") + "a.b".replace(/\./, "") + "a/b".replace(/\//g, "|")`, "acaba|b"},
		{`/[\]\/]/.test("]") + "," + /[^]/.test("\n") + "," + /a{2}/.test("aa") + "," + /a{/.test("a{")`, "true,true,true,true"},
		{`/A\x42\cJ?/.test("AB")`, "true"},
		{`/^(?:foo|bar)$/.test("bar")`, "true"},
		{`"x".match(/(?=x)/) !== undefined`, "true"},
		{`/(a)\1/.test("aa")`, "true"},
		{`/\bfoo\b/.test("a foo b") + "," + /\s+$/.test("x  ") + "," + /[\w-]+/.exec("ab-c d")[0]`, "true,true,ab-c"},
		{`"1,2;3".split(/[,;]/).join("")`, "123"},
		{`"a1b".split(/(\d)/).join("|")`, "a|1|b"},
		{`/a/.test("€a") + "," + "€ab".search(/b/) + "," + "€ab".replace(/a/, "é").charCodeAt(1)`, "true,2,233"},
		{`/(\d)(\d)/.test("12"); RegExp.$1 + RegExp.$2 + RegExp.lastMatch`, "1212"},
		{`String(/a\/b/gi)`, `/a\/b/gi`},
		{`var r = /x/; r.compile("y"); r.test("y")`, "true"},
		{`"aaa".lastIndexOf("a") + "abc".replace(/(?:)/g, "-")`, "2-a-b-c-"},
		{`"a\nb".match(/^b$/m)[0] + /a.c/.test("a\nc")`, "bfalse"},
	})
}

func TestJSON(t *testing.T) {
	check(t, []scriptCase{
		{`var o = JSON.parse('{"a": [1, 2, {"b": null}], "c": "x\\u0041\\n", "d": true, "e": -1.5e2}'); o.a[2].b + o.c + o.d + o.e + o.a.length`, "nullxA\ntrue-1503"},
		{`JSON.stringify({a: [1, "x", null, undefined], b: {c: true}, f: function () {}, u: undefined})`, `{"a":[1,"x",null,null],"b":{"c":true}}`},
		{`JSON.stringify("a\"b\n") + JSON.stringify(NaN) + JSON.stringify([]) + JSON.stringify({})`, `"a\"b\n"null[]{}`},
		{`JSON.stringify({a: 1, b: [1]}, null, 1)`, "{\n \"a\": 1,\n \"b\": [\n  1\n ]\n}"},
		{`var r; try { JSON.parse("{bad") } catch (e) { r = e.name } r`, "SyntaxError"},
		{`JSON.parse("[1, 2, 3]").length + JSON.parse('"s"') + JSON.parse(" 12 ")`, "3s12"},
	})
}

func TestConditionalCompilation(t *testing.T) {
	check(t, []scriptCase{
		{`var r = "plain"; /*@cc_on r = "jscript"; @*/ r`, "jscript"},
		{`var r = 0; /*@cc_on @if (@_jscript_version >= 5) r = 1; @else r = 2; @end @*/ r`, "1"},
		{`var r = 0; /*@cc_on @if (@_jscript_version >= 99) r = 1; @elif (@_win32) r = 3; @else r = 2; @end @*/ r`, "3"},
		{`/*@cc_on @set @x = 4 @*/ var r = /*@cc_on @x + @*/ 1; r`, "5"},
		{`var r = 1; /*@ r = 2; @*/ r`, "1"},
		{`var r = 1; /*@if (@_jscript) r = 2; @end @*/ r`, "2"},
		{`var js = /*@cc_on!@*/false; js`, "true"},
		{`//@cc_on
var r = 1;
//@if (@_win64)
r = 64;
//@end
r`, "64"},
	})
}

func TestTolerance(t *testing.T) {
	// Outside a try block an undefined name is a diagnostic, not the end.
	got, rt := run(t, `var a = 1; missing(1, 2); nothing.prop.deeper; a = 2; a`)
	if got != "2" || len(rt.Notes()) == 0 {
		t.Fatalf("got %q, notes %v", got, rt.Notes())
	}
	// A syntax error skips the statement and keeps the rest.
	got, rt = run(t, "var a = 1; var = ; a = 5; a")
	if got != "5" || !strings.Contains(strings.Join(rt.Notes(), "\n"), "syntax error") {
		t.Fatalf("got %q, notes %v", got, rt.Notes())
	}
	got, rt = run(t, `throw new Error("stop"); 5`)
	if !strings.Contains(strings.Join(rt.Notes(), "\n"), "uncaught exception") {
		t.Fatalf("got %q, notes %v", got, rt.Notes())
	}
}

func TestLimits(t *testing.T) {
	rt := New(nil, runtime.Limits{MaxSteps: 5000})
	rt.Run(Parse(`for (;;) {}`))
	if !rt.Halted() || !strings.Contains(strings.Join(rt.Notes(), "\n"), runtime.StepBudgetNote) {
		t.Fatalf("step budget not reported: %v", rt.Notes())
	}
	// A string that doubles until the limit ends as a catchable error.
	got, rt := run(t, `var s = "xxxxxxxxxxxxxxxx", r = "no"; try { for (;;) s += s } catch (e) { r = "caught" } r`)
	if got != "caught" || len(rt.LimitsHit()) == 0 {
		t.Fatalf("got %q limits %v notes %v", got, rt.LimitsHit(), rt.Notes())
	}
	got, rt = run(t, `var a = [], r = "no"; try { a.length = 4294967295; a[4294967294] = 1; r = a.length } catch (e) { r = "caught" } r`)
	if rt.Halted() {
		t.Fatalf("huge array halted the run: %v", rt.Notes())
	}
	_ = got
	// Deep recursion is an error the script can catch, not a crash.
	got, _ = run(t, `function f(n) { return f(n + 1) } var r = "no"; try { f(0) } catch (e) { r = "deep" } r`)
	if got != "deep" {
		t.Fatalf("recursion: got %q", got)
	}
	// Deeply nested source does not overflow the parser.
	got, _ = run(t, strings.Repeat("(", 5000)+"1"+strings.Repeat(")", 5000))
	_ = got
	run(t, strings.Repeat("[", 100000))
	run(t, strings.Repeat("{", 100000))
	run(t, "x"+strings.Repeat(".a", 100000))
	run(t, "x="+strings.Repeat("1+", 100000)+"1")
	run(t, "x="+strings.Repeat("-", 100000)+"1")
	run(t, "x="+strings.Repeat("a?b:", 100000)+"1")
	run(t, "x="+strings.Repeat("f(", 100000))
	run(t, strings.Repeat("if(1)", 100000))
	run(t, strings.Repeat("function f(){", 100000))
}

func TestErrorsAndGlobals(t *testing.T) {
	check(t, []scriptCase{
		{`var e = new Error("boom"); e.message + "|" + e.description + "|" + e.name + "|" + e`, "boom|boom|Error|Error: boom"},
		{`var e = new Error(5, "five"); e.number + e.description`, "5five"},
		{`var e = new TypeError("t"); (e instanceof Error) + "," + (e instanceof TypeError) + "," + e.name`, "true,true,TypeError"},
		{`var r; try { undefined.x } catch (e) { r = typeof e.number + typeof e.message } r`, "numberstring"},
		{`var r; try { throw new RangeError("r") } catch (e) { r = e.toString() } r`, "RangeError: r"},
		{`var r = ""; try { try { x.y.z } finally { r += "f" } } catch (e) { r += "c" } r`, "fc"},
		{`ScriptEngine() + ScriptEngineMajorVersion() + "." + ScriptEngineMinorVersion()`, "JScript5.8"},
		{`typeof ActiveXObject + typeof WScript + typeof GetObject + typeof Enumerator + typeof VBArray`, "functionundefinedfunctionfunctionfunction"},
		{`var e = new Enumerator(["a", "b"]), s = ""; for (; !e.atEnd(); e.moveNext()) s += e.item(); e.moveFirst(); s + e.item()`, "aba"},
		{`unescape("%u0041%20%7E") + escape("~!*()'") + encodeURIComponent("~!*()'")`, "A ~%7E%21*%28%29%27~!*()'"},
		{`var r; try { decodeURIComponent("%E0%A4%A") } catch (e) { r = e.name } r`, "URIError"},
		{`isNaN(parseInt("x")) + "," + parseInt("101", 2) + "," + parseInt("7", 99)`, "true,5,NaN"},
		{`String(null) + String(undefined) + String(true) + String(12.50) + String([1, [2]]) + String({})`, "nullundefinedtrue12.51,2[object Object]"},
		{`Boolean("") + "," + Boolean("0") + "," + !!NaN + "," + !![] + "," + !!null`, "false,true,false,true,false"},
		{`Object.prototype.toString.call(function () {}) + Object.prototype.toString.call(/x/) + Object.prototype.toString.call("s")`, "[object Function][object RegExp][object String]"},
		{`var o = new Object(); o.a = 1; var n = new Number(5); var b = new Boolean(true); typeof o + typeof n + (n + 1) + (b == true)`, "objectobject6true"},
		{`function F() {} F.prototype.x = 1; var f = new F(); f.x = 2; delete f.x; f.x + "," + f.hasOwnProperty("x") + "," + F.prototype.isPrototypeOf(f)`, "1,false,true"},
		{`var a = "x"; var g = this; g["a"] + (typeof this.Math) + ("a" in this)`, "xobjecttrue"},
		{`atob("aGVsbG8=") + btoa("hi")`, "helloaGk="},
	})
}

func TestUnsupportedRegExpDegrades(t *testing.T) {
	// A lookahead is dropped and a backreference approximated: the script
	// keeps running and the report says so.
	got, rt := run(t, `var a = /foo(?=bar)/.test("foobar"); var b = "aXbXc".replace(/(X)b\1/, "-"); a + b`)
	if got != "truea-c" {
		t.Errorf("got %q", got)
	}
	notes := strings.Join(rt.Notes(), "\n")
	if !strings.Contains(notes, "lookahead") || !strings.Contains(notes, "backreference") {
		t.Errorf("notes: %v", rt.Notes())
	}
	// A pattern that cannot be compiled matches nothing.
	got, rt = run(t, `var r = "ok"; var m = new RegExp("a{5,2}").test("aaaaa"); r + m`)
	if got != "okfalse" || len(rt.Notes()) == 0 {
		t.Errorf("got %q notes %v", got, rt.Notes())
	}
	// Inside a try block a malformed pattern is the error JScript throws.
	got, _ = run(t, `var r; try { new RegExp("(") } catch (e) { r = e.name } r`)
	if got != "SyntaxError" {
		t.Errorf("got %q", got)
	}
}

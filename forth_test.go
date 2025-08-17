package awfool

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestNumbers(t *testing.T) {
	type testCase struct {
		in  string
		out Word
		err error
	}
	tests := []testCase{
		{"0", 0, nil},
		{"+0", 0, nil},
		{"-0", 0, nil},
		{"+65536", 0x10000, nil},
		{"-65536", 0xffff0000, nil},
		{"2147483647", 0x7FFFFFFF, nil},
		{"2147483648", 0x80000000, nil},
		{"-2147483648", 0x80000000, nil},
		{"+2147483648", 0, strconv.ErrRange},
		{"4294967295", 0xffffffff, nil},
		{"+4294967295", 0, strconv.ErrRange},
		{"-4294967295", 0, strconv.ErrRange},
		{"4294967296", 0, strconv.ErrRange},
		{"0o777", 0o777, nil},
		{"-0o777", 0xfffffe01, nil},
		{"0x777", 0x777, nil},
		{"-0x777", 0xfffff889, nil},
		{"0b777", 0, strconv.ErrSyntax},
		{"0b111", 7, nil},
		{"", 0, strconv.ErrSyntax},
		{"+", 0, strconv.ErrSyntax},
		{"-", 0, strconv.ErrSyntax},
		{"-0x10", 0xfffffff0, nil},
	}
	for _, x := range tests {
		word, err := ParseNumber(x.in)
		if !errors.Is(err, x.err) {
			t.Error("unexpected error", err, "/", x.in)
		}
		if err == nil && word != x.out {
			t.Error("unexpected output", word, "/", x.in)
		}
	}
}

func TestComments(t *testing.T) {
	type testCase struct {
		in  string
		out string
	}
	tests := []testCase{
		{"", ""},
		{"(asd", "(asd"},
		{"( asd", ""},
		{"( asd ) qwe", "qwe"},
		{"( asd )qwe", "qwe"},
		{"( asd) qwe", "qwe"},
		{"( asd)qwe", "qwe"},
		{"a(asd", "a(asd"},
		{"a( asd", "a( asd"},
		{"a( asd ) qwe", "a( asd ) qwe"},
		{"a( asd )qwe", "a( asd )qwe"},
		{"a( asd) qwe", "a( asd) qwe"},
		{"a( asd)qwe", "a( asd)qwe"},
		{"a (asd", "a (asd"},
		{"a ( asd", "a"},
		{"a ( asd ) qwe", "a qwe"},
		{"a ( asd )qwe", "a qwe"},
		{"a ( asd) qwe", "a qwe"},
		{"a ( asd)qwe", "a qwe"},
	}
	for _, x := range tests {
		out := StripComments(x.in)
		if out != x.out {
			t.Error("unexpected output", out, "/", x.in)
		}
	}
}

func TestWordArityList(t *testing.T) {
	var w Word
	if take, _ := WordConstArity(w); take != IllegalArity {
		t.Error("Zero word with strange arity", w)
	}
	if take, _ := WordConstArity(IllegalInstruction); take != IllegalArity {
		t.Error("IllegalInstruction with strange arity", w)
	}
	for w = MinWord; w <= MaxWord; w++ {
		if !IsVariableArity(w) {
			take, _ := WordConstArity(w)
			if take == IllegalArity {
				t.Error("word with strange arity", w)
			}
		}
	}
	if ValuesOffset != MaxWord+1 {
		t.Error("ValuesOffset goes wild")
	}
	if IsVariableArity(ValuesOffset) {
		t.Error("Values of variable arity")
	}
	if take, give := WordConstArity(ValuesOffset); take != 0 || give != 1 {
		t.Error("Values of strange arity")
	}
}

func TestMaxStackSize(t *testing.T) {
	type testCase struct {
		in string
		sz int
	}
	tests := []testCase{
		{"1 2 +", 2},
		{"1 2 -", 2},
		{"1 2 *", 2},
		{"1 2 /", 2},
		{"1 2 MOD", 2},
		{"2 1 0 2 PICK", 4},
		{"0 0 PICK", 2},
		{"0 0 ROLL", 2},
		{"0 ?DUP", 2},
	}
	for _, x := range tests {
		p, err := NewProg(x.in, nil)
		if err != nil {
			t.Error("unexpected err", err)
		}
		sz, err := p.MaxStackSize()
		if err != nil || sz != x.sz {
			t.Errorf("unexpected StackSize %d %v %s %v", sz, err, "/", x.in)
		}
	}
}

func TestForthStandard(t *testing.T) {
	// These tests come from https://forth-standard.org/standard/testsuite
	// TODO: More test are available at https://github.com/gerryjackson/forth2012-test-suite/blob/master/src/core.fr
	// TODO: division tests needed
	// https://forth-standard.org/standard/core/TimesDivMOD
	// https://forth-standard.org/standard/core/TimesDiv
	// https://forth-standard.org/standard/core/DivMOD
	// https://forth-standard.org/standard/core/Div
	forth := strings.TrimSpace(`
T{ ( A comment)1234 -> 1234 ( FIXED: standard says "empty" gforth says 1234 ) }T
T{        0  5 + ->          5 }T
T{        5  0 + ->          5 }T
T{        0 -5 + ->         -5 }T
T{       -5  0 + ->         -5 }T
T{        1  2 + ->          3 }T
T{        1 -2 + ->         -1 }T
T{       -1  2 + ->          1 }T
T{       -1 -2 + ->         -3 }T
T{       -1  1 + ->          0 }T
T{ MID-UINT  1 + -> MID-UINT+1 }T
T{          0  5 - ->       -5 }T
T{          5  0 - ->        5 }T
T{          0 -5 - ->        5 }T
T{         -5  0 - ->       -5 }T
T{          1  2 - ->       -1 }T
T{          1 -2 - ->        3 }T
T{         -1  2 - ->       -3 }T
T{         -1 -2 - ->        1 }T
T{          0  1 - ->       -1 }T
T{ MID-UINT+1  1 - -> MID-UINT }T
T{  0  0 * ->  0 ( TEST IDENTITIE ) }T
T{  0  1 * ->  0 }T
T{  1  0 * ->  0 }T
T{  1  2 * ->  2 }T
T{  2  1 * ->  2 }T
T{  3  3 * ->  9 }T
T{ -3  3 * -> -9 }T
T{  3 -3 * -> -9 }T
T{ -3 -3 * ->  9 }T
T{ MID-UINT+1 1 RSHIFT 2 *               -> MID-UINT+1 }T
T{ MID-UINT+1 2 RSHIFT 4 *               -> MID-UINT+1 }T
T{ MID-UINT+1 1 RSHIFT MID-UINT+1 OR 2 * -> MID-UINT+1 }T
T{        0 1+ ->          1 }T
T{       -1 1+ ->          0 }T
T{        1 1+ ->          2 }T
T{ MID-UINT 1+ -> MID-UINT+1 }T
T{          2 1- ->        1 }T
T{          1 1- ->        0 }T
T{          0 1- ->       -1 }T
T{ MID-UINT+1 1- -> MID-UINT }T
T{   0S 2*       ->   0S }T
T{    1 2*       ->    2 }T
T{ 4000 2*       -> 8000 }T
T{   1S 2* 1 XOR ->   1S }T
T{  MSB 2*       ->   0S }T
T{          0S 2/ ->   0S }T
T{           1 2/ ->    0 }T
T{        4000 2/ -> 2000 }T
T{          1S 2/ ->   1S ( MSB PROPOGATED ) }T
T{    1S 1 XOR 2/ ->   1S }T
T{ MSB 2/ MSB AND ->  MSB }T
T{       0 ABS ->          0 }T
T{       1 ABS ->          1 }T
T{      -1 ABS ->          1 }T
T{ MIN-INT ABS -> MID-UINT+1 }T
T{  0 NEGATE ->  0 }T
T{  1 NEGATE -> -1 }T
T{ -1 NEGATE ->  1 }T
T{  2 NEGATE -> -2 }T
T{ -2 NEGATE ->  2 }T
T{       0       1 MAX ->       1 }T
T{       1       2 MAX ->       2 }T
T{      -1       0 MAX ->       0 }T
T{      -1       1 MAX ->       1 }T
T{ MIN-INT       0 MAX ->       0 }T
T{ MIN-INT MAX-INT MAX -> MAX-INT }T
T{       0 MAX-INT MAX -> MAX-INT }T
T{       0       0 MAX ->       0 }T
T{       1       1 MAX ->       1 }T
T{       1       0 MAX ->       1 }T
T{       2       1 MAX ->       2 }T
T{       0      -1 MAX ->       0 }T
T{       1      -1 MAX ->       1 }T
T{       0 MIN-INT MAX ->       0 }T
T{ MAX-INT MIN-INT MAX -> MAX-INT }T
T{ MAX-INT       0 MAX -> MAX-INT }T
T{       0       1 MIN ->       0 }T
T{       1       2 MIN ->       1 }T
T{      -1       0 MIN ->      -1 }T
T{      -1       1 MIN ->      -1 }T
T{ MIN-INT       0 MIN -> MIN-INT }T
T{ MIN-INT MAX-INT MIN -> MIN-INT }T
T{       0 MAX-INT MIN ->       0 }T
T{       0       0 MIN ->       0 }T
T{       1       1 MIN ->       1 }T
T{       1       0 MIN ->       0 }T
T{       2       1 MIN ->       1 }T
T{       0      -1 MIN ->      -1 }T
T{       1      -1 MIN ->      -1 }T
T{       0 MIN-INT MIN -> MIN-INT }T
T{ MAX-INT MIN-INT MIN -> MIN-INT }T
T{ MAX-INT       0 MIN ->       0 }T
T{ FALSE -> 0 }T
T{ FALSE -> <FALSE> }T
T{ TRUE -> <TRUE> }T
T{ TRUE -> 0 INVERT }T
T{  0  0 = -> <TRUE>  }T
T{  1  1 = -> <TRUE>  }T
T{ -1 -1 = -> <TRUE>  }T
T{  1  0 = -> <FALSE> }T
T{ -1  0 = -> <FALSE> }T
T{  0  1 = -> <FALSE> }T
T{  0 -1 = -> <FALSE> }T
T{        0 0= -> <TRUE>  }T
T{        1 0= -> <FALSE> }T
T{        2 0= -> <FALSE> }T
T{       -1 0= -> <FALSE> }T
T{ MAX-UINT 0= -> <FALSE> }T
T{ MIN-INT  0= -> <FALSE> }T
T{ MAX-INT  0= -> <FALSE> }T
T{       0 0< -> <FALSE> }T
T{      -1 0< -> <TRUE>  }T
T{ MIN-INT 0< -> <TRUE>  }T
T{       1 0< -> <FALSE> }T
T{ MAX-INT 0< -> <FALSE> }T
T{       0       1 < -> <TRUE>  }T
T{       1       2 < -> <TRUE>  }T
T{      -1       0 < -> <TRUE>  }T
T{      -1       1 < -> <TRUE>  }T
T{ MIN-INT       0 < -> <TRUE>  }T
T{ MIN-INT MAX-INT < -> <TRUE>  }T
T{       0 MAX-INT < -> <TRUE>  }T
T{       0       0 < -> <FALSE> }T
T{       1       1 < -> <FALSE> }T
T{       1       0 < -> <FALSE> }T
T{       2       1 < -> <FALSE> }T
T{       0      -1 < -> <FALSE> }T
T{       1      -1 < -> <FALSE> }T
T{       0 MIN-INT < -> <FALSE> }T
T{ MAX-INT MIN-INT < -> <FALSE> }T
T{ MAX-INT       0 < -> <FALSE> }T
T{       0       1 > -> <FALSE> }T
T{       1       2 > -> <FALSE> }T
T{      -1       0 > -> <FALSE> }T
T{      -1       1 > -> <FALSE> }T
T{ MIN-INT       0 > -> <FALSE> }T
T{ MIN-INT MAX-INT > -> <FALSE> }T
T{       0 MAX-INT > -> <FALSE> }T
T{       0       0 > -> <FALSE> }T
T{       1       1 > -> <FALSE> }T
T{       1       0 > -> <TRUE>  }T
T{       2       1 > -> <TRUE>  }T
T{       0      -1 > -> <TRUE>  }T
T{       1      -1 > -> <TRUE>  }T
T{       0 MIN-INT > -> <TRUE>  }T
T{ MAX-INT MIN-INT > -> <TRUE>  }T
T{ MAX-INT       0 > -> <TRUE>  }T
T{        0        1 U< -> <TRUE>  }T
T{        1        2 U< -> <TRUE>  }T
T{        0 MID-UINT U< -> <TRUE>  }T
T{        0 MAX-UINT U< -> <TRUE>  }T
T{ MID-UINT MAX-UINT U< -> <TRUE>  }T
T{        0        0 U< -> <FALSE> }T
T{        1        1 U< -> <FALSE> }T
T{        1        0 U< -> <FALSE> }T
T{        2        1 U< -> <FALSE> }T
T{ MID-UINT        0 U< -> <FALSE> }T
T{ MAX-UINT        0 U< -> <FALSE> }T
T{ MAX-UINT MID-UINT U< -> <FALSE> }T
T{ 0 0 AND -> 0 }T
T{ 0 1 AND -> 0 }T
T{ 1 0 AND -> 0 }T
T{ 1 1 AND -> 1 }T
T{ 0 INVERT 1 AND -> 1 }T
T{ 1 INVERT 1 AND -> 0 }T
T{ 0S 0S AND -> 0S }T
T{ 0S 1S AND -> 0S }T
T{ 1S 0S AND -> 0S }T
T{ 1S 1S AND -> 1S }T
T{ 0S 0S OR -> 0S }T
T{ 0S 1S OR -> 1S }T
T{ 1S 0S OR -> 1S }T
T{ 1S 1S OR -> 1S }T
T{ 0S 0S XOR -> 0S }T
T{ 0S 1S XOR -> 1S }T
T{ 1S 0S XOR -> 1S }T
T{ 1S 1S XOR -> 0S }T
T{ 0S INVERT -> 1S }T
T{ 1S INVERT -> 0S }T
T{    1 0 RSHIFT -> 1 }T
T{    1 1 RSHIFT -> 0 }T
T{    2 1 RSHIFT -> 1 }T
T{    4 2 RSHIFT -> 1 }T
T{ $8000 $F ( FIXED, was: 8000 F ) RSHIFT -> 1 ( Biggest ) }T
T{  MSB 1 RSHIFT MSB AND ->   0 ( RSHIFT zero fills MSBs ) }T
T{  MSB 1 RSHIFT     2*  -> MSB }T
T{   1 0 LSHIFT ->    1 }T
T{   1 1 LSHIFT ->    2 }T
T{   1 2 LSHIFT ->    4 }T
T{   1 $F ( FIXED, was F ) LSHIFT -> $8000 ( FIXED: was 8000 ) ( BIGGEST GUARANTEED SHIFT ) }T
T{  1S 1 LSHIFT 1 XOR -> 1S }T
T{ MSB 1 LSHIFT ->    0 }T
T{ 0 1 DEPTH -> 0 1 2 }T
T{   0 DEPTH -> 0 1   }T
T{     DEPTH -> 0     }T
T{ 1 2 DROP -> 1 }T
T{ 0   DROP ->   }T
T{ 1 DUP -> 1 1 }T
T{ 1 2 OVER -> 1 2 1 }T
T{ 1 2 SWAP -> 2 1 }T
T{ 1 2 2DROP -> }T
T{ 1 2 2DUP -> 1 2 1 2 }T
T{ 1 2 3 4 2OVER -> 1 2 3 4 1 2 }T
T{ 1 2 3 4 2SWAP -> 3 4 1 2 }T 
T{ -1 ?DUP -> -1 -1 }T
T{  0 ?DUP ->  0    }T
T{  1 ?DUP ->  1  1 }T
T{ 1 2 3 ROT -> 2 3 1 }T
T{ 1 2 0 PICK -> 1 2 DUP }T
T{ 1 2 1 PICK -> 1 2 OVER }T
T{ 10 11 12 2 ROLL -> 10 11 12 ROT }T
T{ 10 11 12 1 ROLL -> 10 11 12 SWAP}T
T{ 10 11 12 0 ROLL -> 10 11 12 }T
T{ #1289       -> 1289      }T
T{ #12346789  -> 12346789   }T
T{ #-1289      -> -1289     }T
T{ #-12346789 -> -12346789  }T
T{ $12eF       -> 4847      }T
T{ $12aBcDeF  -> 313249263  }T
T{ $-12eF      -> -4847     }T
T{ $-12AbCdEf -> -313249263 }T
T{ %10010110   -> 150       }T
T{ %-10010110  -> -150      }T
T{ ( FIXED: unsupported 'z' ) 122        -> 122         }T
T{ 0 INVERT -> MAX-UINT }T
T{ 0 INVERT 1 RSHIFT -> MAX-INT }T
T{ 0 INVERT 1 RSHIFT -> MID-UINT }T
T{ 0 INVERT 1 RSHIFT INVERT -> MIN-INT }T
T{ 0 INVERT 1 RSHIFT INVERT -> MID-UINT+1 }T
T{ 0S -> <FALSE> }T
T{ 1S -> <TRUE> }T
`)
	names := []string{"MAX-UINT", "MID-UINT", "MIN-INT", "MID-UINT+1", "MAX-INT",
		"<FALSE>", "<TRUE>", "0S", "1S", "MSB"}
	values := []Word{0xFFFFFFFF, 0x7FFFFFFF, 0x80000000, 0x80000000, 0x7FFFFFFF,
		0, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0x80000000}
	for f := range strings.Lines(forth) {
		f = strings.TrimSpace(f)
		f, ok := strings.CutPrefix(f, "T{")
		if !ok {
			t.Error("missing prefix", f)
		}
		f, ok = strings.CutSuffix(f, "}T")
		if !ok {
			t.Error("missing suffix", f)
		}
		f2 := strings.SplitN(f, "->", 2)
		if len(f2) != 2 {
			t.Error("testcase w/o two stacks", f)
		}
		p0, err := NewProg(f2[0], names)
		if err != nil {
			t.Error("failed to compile", f2[0], err)
		}
		p1, err := NewProg(f2[1], names)
		if err != nil {
			t.Error("failed to compile", f2[1], err)
		}
		sz0, err := p0.MaxStackSize()
		if err != nil {
			t.Error("bad stack size", f2[0], err)
		}
		sz1, err := p1.MaxStackSize()
		if err != nil {
			t.Error("bad stack size", f2[1], err)
		}
		s0 := make([]Word, 0, sz0)
		s1 := make([]Word, 0, sz1)
		s0 = Execute(s0, values, &p0)
		s1 = Execute(s1, values, &p1)
		if !slices.Equal(s0, s1) {
			t.Error("not equal T{", f2[0], "}T -> T{", f2[1], "}T", s0, s1)
		}
	}
}

func BenchmarkMathRand(b *testing.B) {
	names := []string{"AWG-MAX", "AWG-TYPE", "AWG-LEN"}
	values := []Word{1420 + 32, 4, 32}
	programs := []string{
		"AWG-LEN 127 + 0xFFFFFF80 AND AWG-MAX MIN",
		"AWG-MAX 1+ CHOOSE AWG-LEN MIN",
		"AWG-TYPE 1 = 227 ( 227=79+148 ) AND AWG-TYPE 2 = 152 ( 152=92+60 ) AND OR AWG-LEN MAX",
	}

	for i, code := range programs {
		b.Run(fmt.Sprintf("%d", i), func(b *testing.B) {
			p, err := NewProg(code, names)
			if err != nil {
				b.Error(err)
			}
			sz, err := p.MaxStackSize()
			if err != nil {
				b.Error(err)
			}
			stack := make([]Word, 0, sz)
			for b.Loop() {
				values[2]++
				if values[2] > values[0] {
					values[2] = 32
				}
				stack = Execute(stack, values, &p)
			}
		})
	}

}

// SPDX-License-Identifier: MIT
//
// Copyright (C) 2025 Leonid Evdokimov. All Rights Reserved.

// Package awfool implements small subset of Forth language for AmneziaWG configuration parser.
//
// The goal is to give user an expressive RPN calculator to specify padding scheme they prefer.
//
// The math is done using signed and unsigned 32-bit integers.  Double-cell values are not implemented.
// 32-bit numbers should be enough to calculate 16-bit length of IP packet :-)  Numbers are decimal by
// default following Gforth lead. BASE word is intentionally left unimplemented to prevent confusion.
// Common number prefixes are: `&` and `#` for dec, `%` and `0b` for bin, `$` and `0x` for hex. Sign is
// placed before prefix, so it's -0x0A and not 0x-0A.  May the Forth be with you.
//
// Examples of possible configuration are:
//  - Pad every message to to the closest multiple of 128 octets per NDSS-PADDING from RFC 8467 Padding
//    Policies for Extension Mechanisms for DNS:
//    S = AWG-LEN 127 + 0xFFFFFF80 AND AWG-MAX MIN
//  - Random padding:
//    S = AWG-MAX 1+ CHOOSE AWG-LEN MIN
//  - Amnezia-1.5 padding with S1 = 79 and S2 = 60:
//    S = AWG-TYPE 1 = 227 ( 227=79+148 ) AND AWG-TYPE 2 = 152 ( 152=92+60 ) AND OR AWG-LEN MAX
//
// Implemented Forth words are:
//
// 6.1.0080 (     paren comment   T{ ( A comment)1234 -> 1234 }T
//
// 6.1.0120 +      ( n1|u1 n2|u2 -- n3|u3 )
// 6.1.0160 -      ( n1|u1 n2|u2 -- n3|u3 )
// 6.1.0090 *      ( n1|u1 n2|u2 -- n3|u3 )
// 6.1.0230 /      ( n1 n2 -- n3 ) Divide n1 by n2, giving the single-cell quotient n3.
// 6.1.1890 MOD    ( n1 n2 -- n3 ) Divide n1 by n2, giving the single-cell remainder n3.
// 6.1.0100 */     ( n1 n2 n3 -- n4 ) i64 d := n1 * n2; n4 = d / n3
// 6.1.0240 /MOD   ( n1 n2 -- n3 n4 ) Divide n1 by n2, giving the single-cell remainder n3 and the single-cell quotient n4.
// 6.1.0110 */MOD  ( n1 n2 n3 -- n4 n5 ) i64 d := n1 * n2; . n4 = d % n3; n5 = d / n3; https://forth-standard.org/standard/core/TimesDivMOD
// 6.1.0290 1+     ( n1|u1 -- n2|u2 ) Add one (1) to n1|u1 giving the sum n2|u2.
// 6.1.0300 1-     ( n1|u1 -- n2|u2 ) Subtract one (1) from n1|u1 giving the difference n2|u2.
// [COMUS]  2+     ( n1|u1 -- n2|u2 ) Add two (2) to n1|u1 giving the sum n2|u2.
// [COMUS]  2-     ( n1|u1 -- n2|u2 ) Subtract two (2) from n1|u1 giving the difference n2|u2.
// 6.1.0320 2*     ( x1 -- x2 ) x2 is the result of shifting x1 one bit toward the most-significant bit, filling the vacated least-significant bit with zero.
// 6.1.0330 2/     ( x1 -- x2 ) x2 is the result of shifting x1 one bit toward the least-significant bit, leaving the most-significant bit unchanged.
//
// 6.1.0690 ABS    ( n -- u ) u is the absolute value of n.
// 6.1.1910 NEGATE ( n1 -- n2 ) Negate n1, giving its arithmetic inverse n2.
// 6.1.1870 MAX    ( n1 n2 -- n3 ) n3 is the greater of n1 and n2.
// 6.1.1880 MIN    ( n1 n2 -- n3 ) n3 is the lesser of n1 and n2.
//
// 6.2.1485 FALSE     ( -- false ) ; Return a false flag.
// 6.2.2298 TRUE      ( -- true ) ; Return a true flag, a single-cell value with all bits set.
// [COMUS]  HIGH-BIT  ( -- mask ) Return a bit mask with only the most-significant bit set. Also called HI-BIT.
// [COMUS]  MAX-N     ( -- +n ) Return largest usable signed integer.
// [COMUS]  RANDOM    ( -- u ) Return a random integer.
// [COMUS]  CHOOSE    ( u -- 0...u-1 ) RANDOM UM* NIP ;
//
// 6.1.0530 =        ( x1 x2 -- flag ) flag is true if and only if x1 is bit-for-bit the same as x2.
// 6.2.0500 <>       ( x1 x2 -- flag )
// 6.1.0270 0=       ( x -- flag ) flag is true if and only if x is equal to zero.
// 6.2.0260 0<>      ( x -- flag ) flag is true if and only if x is not equal to zero.
// 6.1.0250 0<       ( n -- flag ) flag is true if and only if n is less than zero.
// 6.2.0280 0>       ( n -- flag ) flag is true if and only if n is greater than zero.
// 6.1.0480 <        ( n1 n2 -- flag )
// 6.1.0540 >        ( n1 n2 -- flag ) flag is true if and only if n1 is greater than n2.
// 6.1.2340 U<       ( u1 u2 -- flag ) flag is true if and only if u1 is less than u2.
// 6.2.2350 U>       ( u1 u2 -- flag ) flag is true if and only if u1 is greater than u2.
// 6.2.2440 WITHIN   ( n1|u1 n2|u2 n3|u3 -- flag ) ??? TODO ??? (n2|u2 < n3|u3 and (n2|u2 <= n1|u1 and n1|u1 < n3|u3)) or (n2|u2 > n3|u3 and (n2|u2 <= n1|u1 or n1|u1 < n3|u3))
// [COMUS]  BETWEEN  ( n min max -- flag ) OF Return true flag if min<=n<=max, else return false flag.  : BETWEEN  ( n min max - flag )  1+ WITHIN ; 10 1 10 BETWEEN .
//
// 6.1.0720 AND     ( x1 x2 -- x3 ) x3 is the bit-by-bit logical "and" of x1 with x2.
// 6.1.1980 OR      ( x1 x2 -- x3 ) x3 is the bit-by-bit inclusive-or of x1 with x2.
// 6.1.2490 XOR     ( x1 x2 -- x3 ) x3 is the bit-by-bit exclusive-or of x1 with x2.
// 6.1.1720 INVERT  ( x1 -- x2 )    Invert all bits of x1, giving its logical inverse x2.
// 6.1.1805 LSHIFT  ( x1 u -- x2 )  Perform a logical left shift of u bit-places on x1, giving x2. Put zeroes into the least significant bits vacated by the shift.
// 6.1.2162 RSHIFT  ( x1 u -- x2 )  Perform a logical right shift of u bit-places on x1, giving x2. Put zeroes into the most significant bits vacated by the shift.
//
// 6.1.1200 DEPTH  ( -- +n ) +n is the number of single-cell values contained in the data stack before +n was placed on the stack.
// 6.1.1260 DROP   ( x -- ) Remove x from the stack.
// 6.1.1290 DUP    ( x -- x x ) Duplicate x.
// 6.1.1990 OVER   ( x1 x2 -- x1 x2 x1 )
// 6.1.2260 SWAP   ( x1 x2 -- x2 x1 )
// 6.1.0370 2DROP  ( x1 x2 -- )
// 6.1.0380 2DUP   ( x1 x2 -- x1 x2 x1 x2 ) Duplicate cell pair x1 x2.
// 6.1.0400 2OVER  ( x1 x2 x3 x4 -- x1 x2 x3 x4 x1 x2 ) Copy cell pair x1 x2 to the top of the stack.
// 6.1.0430 2SWAP  ( x1 x2 x3 x4 -- x3 x4 x1 x2 ) Exchange the top two cell pairs.
// 6.1.0630 ?DUP   ( x -- 0 | x x ) Duplicate x if it is non-zero.
// [COMUS]  3DUP   ( x1 x2 x3 -- x1 x2 x3 x1 x2 x3 ) Duplicate cell trio x1 x2 x3.
// [COMUS]  4DUP   ( x1 x2 x3 x4 -- x1 x2 x3 x4 x1 x2 x3 x4 ) Duplicate cell quartet x1 x2 x3 x4.
// 6.1.2160 ROT    ( x1 x2 x3 -- x2 x3 x1 )
// [COMUS]  -ROT   ( x1 x2 x3 -- x3 x1 x2 ) Rotate top stack item below the next two items.
// 6.2.2300 TUCK   ( x1 x2 -- x2 x1 x2 )
// 6.2.1930 NIP    ( x1 x2 -- x2 ) Drop the first item below the top of stack.
// 6.2.2030 PICK   ( xu...x1 x0 u -- xu...x1 x0 xu ) Remove u. Copy the xu to the top of the stack.
// 6.2.2150 ROLL   ( xu xu-1 ... x0 u -- xu-1 ... x0 xu ) Remove u. Rotate u+1 items on the top of the stack.
//
// [6.x.xxxx] https://forth-standard.org/standard/core
// [COMUS] http://www.murphywong.net/hello/comus.htm
//
// Operations consuming or producing non-constant amount of stack cells are not implemented to ease
// compile-time verifier.  Those might be implemented later, if they prove to be useful.
//
//
// Operations producing and consuming double-cell values are not implemented,
// but listed below for future reference:
//
// 6.1.2170 S>D     ( n -- d ) Convert the number n to the double-cell number d with the same numerical value.
// 6.1.1810 M*      ( n1 n2 -- d ) d is the signed product of n1 times n2.
// 6.1.2360 UM*     ( u1 u2 -- ud ) Multiply u1 by u2, giving the unsigned double-cell product ud. All values and arithmetic are unsigned.
// 6.1.1561 FM/MOD  ( d1 n1 -- n2 n3 ) Divide d1 by n1, giving the floored quotient n3 and the remainder n2.
// 6.1.2214 SM/REM  ( d1 n1 -- n2 n3 ) Divide d1 by n1, giving the symmetric quotient n3 and the remainder n2. Input and output stack arguments are signed.
// 6.1.2370 UM/MOD  ( ud u1 -- u2 u3 ) Divide ud by u1, giving the quotient u3 and the remainder u2. All values and arithmetic are unsigned.
//
// Alternative to [6.x.xxxx] is http://www.forth200x.org/documents/forth-2012.pdf
// https://www.taygeta.com/forth/dpans.html
// https://wiki.c2.com/?AnsForth
// https://wiki.c2.com/?ForthLanguage
// https://wiki.c2.com/?ForthIsDead

package awfool

import (
	"errors"
	"fmt"
	"math"
	rand_v2 "math/rand/v2"
	"strconv"
	"strings"
)

type Word uint32
type Signed int32
type SignedDouble int64

const WordBitSize = 32

const (
	IllegalInstruction = iota
	Plus
	Minus
	Mul
	Div
	Mod
	MulDiv
	DivMod
	MulDivMod
	OnePlus
	OneMinus
	TwoPlus
	TwoMinus
	TwoMul
	TwoDiv
	Abs
	Negate
	Max
	Min
	False
	True
	HighBit
	MaxN
	Random
	Choose
	Equals
	NotEquals
	ZeroEquals
	ZeroNotEquals
	ZeroLess
	ZeroGreater
	Less
	Greater
	ULess
	UGreater
	Within
	Between
	And
	Or
	Xor
	Invert
	LShift
	RShift
	Depth
	Drop
	Dup
	Over
	Swap
	TwoDrop
	TwoDup
	TwoOver
	TwoSwap
	QuestionDup
	ThreeDup
	FourDup
	Rot
	MinusRot
	Tuck
	Nip
	Pick
	Roll
)

const (
	MinWord      = Plus
	MaxWord      = Roll
	ValuesOffset = MaxWord + 1
)
const (
	FalseValue Word = 0
	TrueValue  Word = 0xFFFFFFFF
)

var errAssertionFailed = errors.New("awfool error: assertion failed")

func ParseWord(w string) Word {
	w = strings.ToUpper(w)
	switch w {
	case "+":
		return Plus
	case "-":
		return Minus
	case "*":
		return Mul
	case "/":
		return Div
	case "MOD":
		return Mod
	case "*/":
		return MulDiv
	case "/MOD":
		return DivMod
	case "*/MOD":
		return MulDivMod
	case "1+":
		return OnePlus
	case "1-":
		return OneMinus
	case "2+":
		return TwoPlus
	case "2-":
		return TwoMinus
	case "2*":
		return TwoMul
	case "2/":
		return TwoDiv
	case "ABS":
		return Abs
	case "NEGATE":
		return Negate
	case "MAX":
		return Max
	case "MIN":
		return Min
	case "FALSE":
		return False
	case "TRUE":
		return True
	case "HIGH-BIT":
		return HighBit
	case "MAX-N":
		return MaxN
	case "RANDOM":
		return Random
	case "CHOOSE":
		return Choose
	case "=":
		return Equals
	case "<>":
		return NotEquals
	case "0=":
		return ZeroEquals
	case "0<>":
		return ZeroNotEquals
	case "0<":
		return ZeroLess
	case "0>":
		return ZeroGreater
	case "<":
		return Less
	case ">":
		return Greater
	case "U<":
		return ULess
	case "U>":
		return UGreater
	case "WITHIN":
		return Within
	case "BETWEEN":
		return Between
	case "AND":
		return And
	case "OR":
		return Or
	case "XOR":
		return Xor
	case "INVERT":
		return Invert
	case "LSHIFT":
		return LShift
	case "RSHIFT":
		return RShift
	case "DEPTH":
		return Depth
	case "DROP":
		return Drop
	case "DUP":
		return Dup
	case "OVER":
		return Over
	case "SWAP":
		return Swap
	case "2DROP":
		return TwoDrop
	case "2DUP":
		return TwoDup
	case "2OVER":
		return TwoOver
	case "2SWAP":
		return TwoSwap
	case "?DUP":
		return QuestionDup
	case "3DUP":
		return ThreeDup
	case "4DUP":
		return FourDup
	case "ROT":
		return Rot
	case "-ROT":
		return MinusRot
	case "TUCK":
		return Tuck
	case "NIP":
		return Nip
	case "PICK":
		return Pick
	case "ROLL":
		return Roll
	default:
		return IllegalInstruction
	}
}

const IllegalArity = -1

func WordConstArity(w Word) (int, int) {
	if w >= ValuesOffset {
		return 0, 1
	}
	switch w {
	case Plus, Minus, Mul, Div, Mod:
		return 2, 1
	case MulDiv:
		return 3, 1
	case DivMod:
		return 2, 2
	case MulDivMod:
		return 3, 2
	case OnePlus, OneMinus, TwoPlus, TwoMinus, TwoMul, TwoDiv, Abs, Negate:
		return 1, 1
	case Max, Min:
		return 2, 1
	case False, True, HighBit, MaxN, Random:
		return 0, 1
	case Choose:
		return 1, 1
	case Equals, NotEquals:
		return 2, 1
	case ZeroEquals, ZeroNotEquals, ZeroLess, ZeroGreater:
		return 1, 1
	case Less, Greater, ULess, UGreater:
		return 2, 1
	case Within, Between:
		return 3, 1
	case And, Or, Xor:
		return 2, 1
	case Invert:
		return 1, 1
	case LShift, RShift:
		return 2, 1
	case Depth:
		return 0, 1
	case Drop:
		return 1, 0
	case Dup:
		return 1, 2
	case Over:
		return 2, 3
	case Swap:
		return 2, 2
	case TwoDrop:
		return 2, 0
	case TwoDup:
		return 2, 4
	case TwoOver:
		return 4, 6
	case TwoSwap:
		return 4, 4
	case ThreeDup:
		return 3, 6
	case FourDup:
		return 4, 8
	case Rot:
		return 3, 3
	case MinusRot:
		return 3, 3
	case Tuck:
		return 2, 3
	case Nip:
		return 2, 1
	default:
		return IllegalArity, 0
	}
}

func IsVariableArity(w Word) bool {
	if w >= ValuesOffset {
		return false
	}
	switch w {
	case QuestionDup, Pick, Roll:
		return true
	default:
		return false
	}
}

func ParseNumber(op string) (Word, error) {
	var sign byte
	input := op
	if len(op) == 0 {
		_, readableErr := strconv.ParseUint(input, 0, WordBitSize)
		return 0, readableErr
	}
	switch op[0] {
	case '+', '-':
		sign, op = op[0], op[1:]
	}

	prefixLen, base := 0, 10
	if len(op) == 0 {
		_, readableErr := strconv.ParseUint(input, 0, WordBitSize)
		return 0, readableErr
	}
	switch op[0] {
	case '&', '#':
		prefixLen, base = 1, 10
	case '%':
		prefixLen, base = 1, 2
	case '$':
		prefixLen, base = 1, 16
	case '0':
		if len(op) >= 2 {
			switch op[1] {
			case 'b', 'B':
				prefixLen, base = 2, 2
			case 'o', 'O':
				prefixLen, base = 2, 8
			case 'x', 'X':
				prefixLen, base = 2, 16
			}
		}
	}
	op = op[prefixLen:]

	// Well, both `$-12eF` and `-$12eF` are valid.
	if sign == 0 && len(op) > 0 && op[0] == '+' || op[0] == '-' {
		sign = op[0]
		op = op[1:]
	}

	if sign == 0 {
		number, err := strconv.ParseUint(op, base, WordBitSize)
		return Word(number), err
	} else {
		number, err := strconv.ParseInt(string(sign)+op, base, WordBitSize)
		return Word(number), err
	}
}

func StripComments(text string) string {
	var wordlist []string
	var comment bool
	for word := range strings.FieldsSeq(text) {
		if word == "(" {
			comment = true
		} else if comment {
			closing := strings.Index(word, ")")
			if closing != -1 {
				word = word[closing+1:]
				if len(word) > 0 {
					wordlist = append(wordlist, word)
				}
				comment = false
			}
		} else {
			wordlist = append(wordlist, word)
		}
	}
	return strings.Join(wordlist, " ")
}

type Prog struct {
	ops     []Word // both Operands (immidiate values) and Operations (Opcodes)
	isValue []bool
}

func (p *Prog) MaxStackSize() (int, error) {
	lo, hi, sz := 0, 0, 0
	for i, word := range p.ops {
		if p.isValue[i] {
			lo++
			hi++
		} else if take, give := WordConstArity(word); take != IllegalArity {
			if lo < take {
				// TODO ToString(Word)
				return 0, fmt.Errorf("stack underflow at word #%d (%q)", i, word)
			}
			lo = lo - take + give
			hi = hi - take + give
		} else if word == QuestionDup {
			if lo == 0 {
				return 0, fmt.Errorf("stack underflow at word #%d (%q)", i, word)
			}
			hi++
		} else if word == Pick || word == Roll {
			if i == 0 {
				return 0, fmt.Errorf("stack underflow at word #%d (%q)", i, word)
			}
			if !p.isValue[i-1] {
				return 0, fmt.Errorf("const argument for word #%d (%q) is expected", i, word)
			}
			u := p.ops[i-1]
			if math.MaxInt32 < u || lo < 2 || lo-2 < int(u) {
				return 0, fmt.Errorf("stack underflow at word #%d (%q)", i, word)
			}
			if word == Roll {
				lo--
				hi--
			}
		} else {
			return 0, errAssertionFailed
		}
		if sz < hi {
			sz = hi
		}
	}
	return sz, nil
}

func Execute(stack []Word, values []Word, p *Prog) []Word {
	for fip := 0; fip < len(p.ops); fip++ {
		stack = Step(stack, values, p, fip)
	}
	return stack
}

func Step(stack []Word, values []Word, p *Prog, fip int) []Word {
	word := p.ops[fip]
	if p.isValue[fip] {
		return append(stack, word)
	}
	if word >= ValuesOffset {
		return append(stack, values[word-ValuesOffset]) // panics on boundary check failure
	}
	pupupu, preprev, prev, last := len(stack)-4, len(stack)-3, len(stack)-2, len(stack)-1
	dropTwo, dropOne := prev, last
	switch word {
	case Plus:
		stack[prev] = stack[prev] + stack[last]
		return stack[:dropOne]
	case Minus:
		stack[prev] = stack[prev] - stack[last]
		return stack[:dropOne]
	case Mul:
		stack[prev] = stack[prev] * stack[last]
		return stack[:dropOne]
	case Div:
		stack[prev] = Word(Signed(stack[prev]) / Signed(stack[last]))
		return stack[:dropOne]
	case Mod:
		stack[prev] = Word(Signed(stack[prev]) % Signed(stack[last]))
		return stack[:dropOne]
	case MulDiv:
		d := SignedDouble(Signed(stack[preprev])) // TODO: might it be simple SignedDouble()
		d *= SignedDouble(Signed(stack[prev]))
		d /= SignedDouble(Signed(stack[last]))
		stack[preprev] = Word(d)
		return stack[:dropTwo]
	case DivMod:
		r := Signed(stack[prev]) % Signed(stack[last])
		q := Signed(stack[prev]) / Signed(stack[last])
		stack[prev], stack[last] = Word(r), Word(q)
		return stack
	case MulDivMod:
		d := SignedDouble(Signed(stack[preprev]))
		d *= SignedDouble(Signed(stack[prev]))
		r := d % SignedDouble(Signed(stack[last]))
		q := d / SignedDouble(Signed(stack[last]))
		stack[preprev], stack[prev] = Word(r), Word(q)
		return stack[:dropOne]
	case OnePlus:
		stack[last]++
		return stack
	case OneMinus:
		stack[last]--
		return stack
	case TwoPlus:
		stack[last] += 2
		return stack
	case TwoMinus:
		stack[last] += 2
		return stack
	case TwoMul:
		stack[last] = Word(Signed(stack[last]) << 1)
		return stack
	case TwoDiv:
		stack[last] = Word(Signed(stack[last]) >> 1)
		return stack
	case Abs:
		x := Signed(stack[last])
		if x < 0 {
			x = -x
			stack[last] = Word(x)
		}
		return stack
	case Negate:
		x := Signed(stack[last])
		stack[last] = Word(-x)
		return stack
	case Max:
		a, b := Signed(stack[prev]), Signed(stack[last])
		stack[prev] = Word(max(a, b))
		return stack[:dropOne]
	case Min:
		a, b := Signed(stack[prev]), Signed(stack[last])
		stack[prev] = Word(min(a, b))
		return stack[:dropOne]
	case False:
		return append(stack, FalseValue)
	case True:
		return append(stack, TrueValue)
	case HighBit:
		return append(stack, Word(1)<<(WordBitSize-1))
	case MaxN:
		return append(stack, math.MaxInt32)
	case Random:
		return append(stack, Word(rand_v2.Uint32()))
	case Choose:
		stack[last] = Word(rand_v2.Uint32N(uint32(stack[last])))
		return stack
	case Equals:
		var flag Word
		if stack[prev] == stack[last] {
			flag = TrueValue
		} else {
			flag = FalseValue
		}
		stack[prev] = flag
		return stack[:dropOne]
	case NotEquals:
		var flag Word
		if stack[prev] != stack[last] {
			flag = TrueValue
		} else {
			flag = FalseValue
		}
		stack[prev] = flag
		return stack[:dropOne]
	case ZeroEquals:
		var flag Word
		if stack[last] == 0 {
			flag = TrueValue
		} else {
			flag = FalseValue
		}
		stack[last] = flag
		return stack
	case ZeroNotEquals:
		var flag Word
		if stack[last] != 0 {
			flag = TrueValue
		} else {
			flag = FalseValue
		}
		stack[last] = flag
		return stack
	case ZeroLess:
		var flag Word
		if Signed(stack[last]) < 0 {
			flag = TrueValue
		} else {
			flag = FalseValue
		}
		stack[last] = flag
		return stack
	case ZeroGreater:
		var flag Word
		if Signed(stack[last]) > 0 {
			flag = TrueValue
		} else {
			flag = FalseValue
		}
		stack[last] = flag
		return stack
	case Less:
		var flag Word
		if Signed(stack[prev]) < Signed(stack[last]) {
			flag = TrueValue
		} else {
			flag = FalseValue
		}
		stack[prev] = flag
		return stack[:dropOne]
	case Greater:
		var flag Word
		if Signed(stack[prev]) > Signed(stack[last]) {
			flag = TrueValue
		} else {
			flag = FalseValue
		}
		stack[prev] = flag
		return stack[:dropOne]
	case ULess:
		var flag Word
		if stack[prev] < stack[last] {
			flag = TrueValue
		} else {
			flag = FalseValue
		}
		stack[prev] = flag
		return stack[:dropOne]
	case UGreater:
		var flag Word
		if stack[prev] > stack[last] {
			flag = TrueValue
		} else {
			flag = FalseValue
		}
		stack[prev] = flag
		return stack[:dropOne]
	case Within:
		// TODO
		return stack
	case Between:
		// TODO
		return stack
	case And:
		stack[prev] = stack[prev] & stack[last]
		return stack[:dropOne]
	case Or:
		stack[prev] = stack[prev] | stack[last]
		return stack[:dropOne]
	case Xor:
		stack[prev] = stack[prev] ^ stack[last]
		return stack[:dropOne]
	case Invert:
		stack[last] = ^stack[last]
		return stack
	case LShift:
		stack[prev] = stack[prev] << stack[last]
		return stack[:dropOne]
	case RShift:
		stack[prev] = stack[prev] >> stack[last]
		return stack[:dropOne]
	case Depth:
		d := Word(len(stack))
		return append(stack, d)
	case Drop:
		return stack[:dropOne]
	case Dup:
		x := stack[last]
		return append(stack, x)
	case Over:
		x := stack[prev]
		return append(stack, x)
	case Swap:
		stack[prev], stack[last] = stack[last], stack[prev]
		return stack
	case TwoDrop:
		return stack[:dropTwo]
	case TwoDup:
		x1, x2 := stack[prev], stack[last]
		return append(stack, x1, x2)
	case TwoOver:
		x1, x2 := stack[pupupu], stack[preprev]
		return append(stack, x1, x2)
	case TwoSwap:
		stack[pupupu], stack[preprev], stack[prev], stack[last] = stack[prev], stack[last], stack[pupupu], stack[preprev]
		return stack
	case QuestionDup:
		if stack[last] != 0 {
			stack = append(stack, stack[last])
		}
		return stack
	case ThreeDup:
		return append(stack, stack[preprev], stack[prev], stack[last])
	case FourDup:
		return append(stack, stack[pupupu], stack[preprev], stack[prev], stack[last])
	case Rot:
		stack[preprev], stack[prev], stack[last] = stack[prev], stack[last], stack[preprev]
		return stack
	case MinusRot:
		stack[preprev], stack[prev], stack[last] = stack[last], stack[preprev], stack[prev]
		return stack
	case Tuck:
		x := stack[last]
		stack[prev], stack[last] = stack[last], stack[prev]
		return append(stack, x)
	case Nip:
		stack[prev] = stack[last]
		return stack[:dropOne]
	case Pick:
		u := int(stack[last])
		xU := stack[len(stack)-2-u]
		stack[last] = xU
		return stack
	case Roll:
		u := int(stack[last])
		xU := stack[len(stack)-2-u]
		copy(stack[len(stack)-2-u:], stack[len(stack)-1-u:])
		stack[prev] = xU
		return stack[:dropOne]
	}
	panic("wut?")
	return stack
}

func NewProg(code string, values []string) (Prog, error) {
	if len(values) >= math.MaxUint32-ValuesOffset { // TODO: off-by-one err?
		panic("awfool forth can't handle that much variables")
	}
	val2ndx := make(map[string]Word)
	for i, word := range values {
		val2ndx[strings.ToUpper(word)] = Word(i) + ValuesOffset
	}
	var p Prog
	for word := range strings.FieldsSeq(StripComments(code)) {
		if w := ParseWord(word); w != IllegalInstruction {
			p.ops = append(p.ops, w)
			p.isValue = append(p.isValue, false)
		} else if n, err := ParseNumber(word); err == nil {
			p.ops = append(p.ops, n)
			p.isValue = append(p.isValue, true)
		} else if w, ok := val2ndx[strings.ToUpper(word)]; ok {
			p.ops = append(p.ops, w)
			p.isValue = append(p.isValue, false)
		} else {
			return Prog{}, fmt.Errorf("unknown word %q", word)
		}
	}
	// TODO: constant folding and partial pre-evaluation?
	p.ops = p.ops[:len(p.ops):len(p.ops)]
	p.isValue = p.isValue[:len(p.isValue):len(p.isValue)]
	return p, nil
}

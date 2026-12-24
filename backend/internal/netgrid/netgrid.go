// Package netgrid cuts an announced network into equal parts and says where an address lies in it: the picture of a
// block on the network page.
package netgrid

import "net/netip"

// maxBits makes 64 parts: enough to tell next door from the other end of a block, few enough to draw.
const maxBits = 6

// Hood lengths: the smallest prefixes announced on the internet, which is also what a reputation spills over.
const (
	hoodBits4 = 24
	hoodBits6 = 48
)

func cellBits(block netip.Prefix) int {
	return min(maxBits, block.Addr().BitLen()-block.Bits())
}

// Cells is the number of parts block is cut into: 64, fewer for a block of fewer addresses.
func Cells(block netip.Prefix) int {
	return 1 << cellBits(block)
}

// Cell is the part of block that addr lies in, counted from 0. addr must be inside block.
func Cell(block netip.Prefix, addr netip.Addr) int {
	b := addr.AsSlice()
	cell := 0
	for i := block.Bits(); i < block.Bits()+cellBits(block); i++ {
		cell = cell<<1 | int(b[i/8]>>(7-i%8)&1)
	}
	return cell
}

// Span is the first and the last part of block that sub covers. sub must be inside block.
func Span(block, sub netip.Prefix) (from, to int) {
	return Cell(block, sub.Masked().Addr()), Cell(block, Last(sub))
}

// Last is the last address of p.
func Last(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	last, _ := netip.AddrFromSlice(b)
	return last
}

// Hood is the neighbourhood of a watched subject: the /24 around an IPv4 one, the /48 around an IPv6 one. ok is false
// for a subnet wider than that, which has no neighbours of that size.
func Hood(p netip.Prefix) (hood netip.Prefix, ok bool) {
	bits := hoodBits4
	if p.Addr().Is6() {
		bits = hoodBits6
	}
	if p.Bits() < bits {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(p.Addr(), bits).Masked(), true
}

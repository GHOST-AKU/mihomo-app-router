package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func makeSyntheticICO(sizes []int) []byte {
	payloads := make([][]byte, len(sizes))
	for i, sz := range sizes {
		// Minimal non-empty dummy payload per image
		p := bytes.Repeat([]byte{byte(i + 1)}, sz)
		payloads[i] = p
	}
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(sizes)))
	off := uint32(6 + len(sizes)*16)
	for i, sz := range sizes {
		dim := byte(sz)
		if sz >= 256 {
			dim = 0
		}
		buf.WriteByte(dim)
		buf.WriteByte(dim)
		buf.WriteByte(0)
		buf.WriteByte(0)
		_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(32))
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(payloads[i])))
		_ = binary.Write(&buf, binary.LittleEndian, off)
		off += uint32(len(payloads[i]))
	}
	for _, p := range payloads {
		buf.Write(p)
	}
	return buf.Bytes()
}

func validateCOFFObject(t *testing.T, coff []byte, wantMachine, wantRelocType uint16, wantIconCount int) {
	t.Helper()
	if len(coff) < 60+18+4 {
		t.Fatalf("COFF too small: %d bytes", len(coff))
	}
	machine := binary.LittleEndian.Uint16(coff[0:2])
	numSec := binary.LittleEndian.Uint16(coff[2:4])
	timeStamp := binary.LittleEndian.Uint32(coff[4:8])
	ptrSym := binary.LittleEndian.Uint32(coff[8:12])
	numSym := binary.LittleEndian.Uint32(coff[12:16])
	if machine != wantMachine {
		t.Fatalf("machine = 0x%x, want 0x%x", machine, wantMachine)
	}
	if numSec != 1 {
		t.Fatalf("numSections = %d, want 1", numSec)
	}
	if timeStamp != 0 {
		t.Fatalf("timestamp = %d, want 0 (deterministic)", timeStamp)
	}
	if numSym != 1 {
		t.Fatalf("numSymbols = %d, want 1", numSym)
	}

	secName := string(bytes.TrimRight(coff[20:28], "\x00"))
	if secName != ".rsrc" {
		t.Fatalf("section name = %q, want .rsrc", secName)
	}
	rawSize := binary.LittleEndian.Uint32(coff[36:40])
	ptrRaw := binary.LittleEndian.Uint32(coff[40:44])
	ptrReloc := binary.LittleEndian.Uint32(coff[44:48])
	numReloc := binary.LittleEndian.Uint16(coff[52:54])
	if ptrRaw != 60 {
		t.Fatalf("ptrToRawData = %d, want 60", ptrRaw)
	}
	wantRelocs := wantIconCount + 1
	if int(numReloc) != wantRelocs {
		t.Fatalf("numRelocations = %d, want %d", numReloc, wantRelocs)
	}
	if ptrReloc != ptrRaw+rawSize {
		t.Fatalf("ptrReloc = %d, want %d", ptrReloc, ptrRaw+rawSize)
	}
	if ptrSym != ptrReloc+uint32(numReloc)*10 {
		t.Fatalf("ptrSym = %d, want %d", ptrSym, ptrReloc+uint32(numReloc)*10)
	}

	rsrc := coff[ptrRaw : ptrRaw+rawSize]
	for i := 0; i < int(numReloc); i++ {
		off := int(ptrReloc) + i*10
		va := binary.LittleEndian.Uint32(coff[off : off+4])
		symIdx := binary.LittleEndian.Uint32(coff[off+4 : off+8])
		rType := binary.LittleEndian.Uint16(coff[off+8 : off+10])
		if symIdx != 0 {
			t.Fatalf("reloc %d symIdx = %d, want 0", i, symIdx)
		}
		if rType != wantRelocType {
			t.Fatalf("reloc %d type = 0x%x, want 0x%x", i, rType, wantRelocType)
		}
		if va+4 > rawSize {
			t.Fatalf("reloc %d va %d out of .rsrc bounds %d", i, va, rawSize)
		}
		dataOff := binary.LittleEndian.Uint32(rsrc[va : va+4])
		dataSize := binary.LittleEndian.Uint32(rsrc[va+4 : va+8])
		if dataOff+dataSize > rawSize {
			t.Fatalf("data entry %d [%d:%d] out of .rsrc bounds %d", i, dataOff, dataOff+dataSize, rawSize)
		}
	}

	symOff := int(ptrSym)
	symName := string(bytes.TrimRight(coff[symOff:symOff+8], "\x00"))
	secNum := int16(binary.LittleEndian.Uint16(coff[symOff+12 : symOff+14]))
	storage := coff[symOff+16]
	if symName != ".rsrc" || secNum != 1 || storage != imageSymClassStatic {
		t.Fatalf("unexpected symbol: name=%q secNum=%d storage=%d", symName, secNum, storage)
	}
	strTabSize := binary.LittleEndian.Uint32(coff[symOff+18 : symOff+22])
	if strTabSize != 4 {
		t.Fatalf("string table size = %d, want 4", strTabSize)
	}
}

func TestBuildCOFFSynthetic(t *testing.T) {
	ico := makeSyntheticICO([]int{16, 32, 48, 256})
	coff1, err := buildCOFF(ico, "amd64")
	if err != nil {
		t.Fatalf("buildCOFF amd64: %v", err)
	}
	coff2, err := buildCOFF(ico, "amd64")
	if err != nil {
		t.Fatalf("buildCOFF amd64 second run: %v", err)
	}
	if !bytes.Equal(coff1, coff2) {
		t.Fatal("buildCOFF output is not deterministic")
	}
	validateCOFFObject(t, coff1, imageFileMachineAMD64, imageRelAMD64ADDR32NB, 4)

	coff386, err := buildCOFF(ico, "386")
	if err != nil {
		t.Fatalf("buildCOFF 386: %v", err)
	}
	validateCOFFObject(t, coff386, imageFileMachineI386, imageRelI386DIR32NB, 4)

	coffARM64, err := buildCOFF(ico, "arm64")
	if err != nil {
		t.Fatalf("buildCOFF arm64: %v", err)
	}
	validateCOFFObject(t, coffARM64, imageFileMachineARM64, imageRelARM64ADDR32NB, 4)
}

func TestBuildCOFFRepoAppICO(t *testing.T) {
	icoPath := filepath.Join("..", "..", "..", "icons", "app.ico")
	raw, err := os.ReadFile(icoPath)
	if os.IsNotExist(err) {
		t.Skip("icons/app.ico not present")
	}
	if err != nil {
		t.Fatal(err)
	}
	items, err := parseICO(raw)
	if err != nil {
		t.Fatalf("parseICO(%s): %v", icoPath, err)
	}
	if len(items) != 4 {
		t.Fatalf("expected 4 icon sizes in app.ico, got %d", len(items))
	}
	coff, err := buildCOFF(raw, "amd64")
	if err != nil {
		t.Fatalf("buildCOFF(%s): %v", icoPath, err)
	}
	validateCOFFObject(t, coff, imageFileMachineAMD64, imageRelAMD64ADDR32NB, len(items))
}

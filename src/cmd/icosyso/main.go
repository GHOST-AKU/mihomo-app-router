package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	rtIcon      uint16 = 3
	rtGroupIcon uint16 = 14
	langENU     uint16 = 0x0409

	imageFileMachineI386  uint16 = 0x014c
	imageFileMachineAMD64 uint16 = 0x8664
	imageFileMachineARM64 uint16 = 0xaa64

	imageRelI386DIR32NB   uint16 = 0x0007
	imageRelAMD64ADDR32NB uint16 = 0x0003
	imageRelARM64ADDR32NB uint16 = 0x0002

	imageScnCntInitData uint32 = 0x00000040
	imageScnMemRead     uint32 = 0x40000000
	imageSymClassStatic uint8  = 3
)

type icoImage struct {
	width      byte
	height     byte
	colorCount byte
	reserved   byte
	planes     uint16
	bitCount   uint16
	data       []byte
}

func parseICO(raw []byte) ([]icoImage, error) {
	if len(raw) < 6 {
		return nil, errors.New("ICO file too small for header")
	}
	reserved := binary.LittleEndian.Uint16(raw[0:2])
	typ := binary.LittleEndian.Uint16(raw[2:4])
	count := int(binary.LittleEndian.Uint16(raw[4:6]))
	if reserved != 0 || typ != 1 {
		return nil, fmt.Errorf("invalid ICO header (reserved=%d type=%d)", reserved, typ)
	}
	if count == 0 {
		return nil, errors.New("ICO contains no images")
	}
	dirEnd := 6 + count*16
	if len(raw) < dirEnd {
		return nil, errors.New("ICO file truncated in directory")
	}

	items := make([]icoImage, 0, count)
	for i := 0; i < count; i++ {
		off := 6 + i*16
		planes := binary.LittleEndian.Uint16(raw[off+4 : off+6])
		bitCount := binary.LittleEndian.Uint16(raw[off+6 : off+8])
		size := binary.LittleEndian.Uint32(raw[off+8 : off+12])
		imgOff := binary.LittleEndian.Uint32(raw[off+12 : off+16])
		if size == 0 {
			return nil, fmt.Errorf("ICO entry %d has zero size", i)
		}
		if uint64(imgOff)+uint64(size) > uint64(len(raw)) {
			return nil, fmt.Errorf("ICO entry %d out of bounds (off=%d size=%d len=%d)", i, imgOff, size, len(raw))
		}
		if planes == 0 {
			planes = 1
		}
		if bitCount == 0 {
			bitCount = 32
		}
		items = append(items, icoImage{
			width:      raw[off],
			height:     raw[off+1],
			colorCount: raw[off+2],
			reserved:   raw[off+3],
			planes:     planes,
			bitCount:   bitCount,
			data:       raw[imgOff : imgOff+size],
		})
	}
	return items, nil
}

func buildGroupIcon(items []icoImage) []byte {
	var buf bytes.Buffer
	buf.Grow(6 + len(items)*14)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(items)))
	for i, it := range items {
		buf.WriteByte(it.width)
		buf.WriteByte(it.height)
		buf.WriteByte(it.colorCount)
		buf.WriteByte(it.reserved)
		_ = binary.Write(&buf, binary.LittleEndian, it.planes)
		_ = binary.Write(&buf, binary.LittleEndian, it.bitCount)
		_ = binary.Write(&buf, binary.LittleEndian, uint32(len(it.data)))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(i+1))
	}
	return buf.Bytes()
}

func writeResDir(buf *bytes.Buffer, numIDEntries uint16) {
	// IMAGE_RESOURCE_DIRECTORY (16 bytes)
	_ = binary.Write(buf, binary.LittleEndian, uint32(0)) // Characteristics
	_ = binary.Write(buf, binary.LittleEndian, uint32(0)) // TimeDateStamp (deterministic)
	_ = binary.Write(buf, binary.LittleEndian, uint16(0)) // MajorVersion
	_ = binary.Write(buf, binary.LittleEndian, uint16(0)) // MinorVersion
	_ = binary.Write(buf, binary.LittleEndian, uint16(0)) // NumberOfNamedEntries
	_ = binary.Write(buf, binary.LittleEndian, numIDEntries)
}

func writeResDirEntry(buf *bytes.Buffer, id uint16, offset uint32, isSubdir bool) {
	if isSubdir {
		offset |= 0x80000000
	}
	_ = binary.Write(buf, binary.LittleEndian, uint32(id))
	_ = binary.Write(buf, binary.LittleEndian, offset)
}

func pad4(buf *bytes.Buffer) {
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
}

func archSpec(arch string) (machine uint16, relocType uint16, err error) {
	switch strings.ToLower(strings.TrimSpace(arch)) {
	case "amd64", "x64", "x86_64":
		return imageFileMachineAMD64, imageRelAMD64ADDR32NB, nil
	case "386", "x86", "i386":
		return imageFileMachineI386, imageRelI386DIR32NB, nil
	case "arm64", "aarch64":
		return imageFileMachineARM64, imageRelARM64ADDR32NB, nil
	default:
		return 0, 0, fmt.Errorf("unsupported architecture %q (expected amd64, 386, or arm64)", arch)
	}
}

func buildCOFF(icoRaw []byte, arch string) ([]byte, error) {
	machine, relocType, err := archSpec(arch)
	if err != nil {
		return nil, err
	}
	items, err := parseICO(icoRaw)
	if err != nil {
		return nil, err
	}
	groupData := buildGroupIcon(items)
	n := len(items)
	totalRes := n + 1

	// Calculate exact byte offsets within .rsrc section.
	// Level 1 (root): 16 + 2*8 = 32 bytes
	offRoot := uint32(0)
	offTypeIcon := offRoot + 16 + 2*8
	offTypeGroup := offTypeIcon + 16 + uint32(n)*8
	offLangIcons := make([]uint32, n)
	cursor := offTypeGroup + 16 + 8
	for i := 0; i < n; i++ {
		offLangIcons[i] = cursor
		cursor += 16 + 8
	}
	offLangGroup := cursor
	cursor += 16 + 8

	offDataEntries := cursor
	cursor += uint32(totalRes) * 16

	var payloadOffsets []uint32
	var payloadSizes []uint32
	var payloads bytes.Buffer
	for _, it := range items {
		payloadOffsets = append(payloadOffsets, cursor+uint32(payloads.Len()))
		payloadSizes = append(payloadSizes, uint32(len(it.data)))
		payloads.Write(it.data)
		pad4(&payloads)
	}
	// Group icon payload
	payloadOffsets = append(payloadOffsets, cursor+uint32(payloads.Len()))
	payloadSizes = append(payloadSizes, uint32(len(groupData)))
	payloads.Write(groupData)
	pad4(&payloads)

	var rsrc bytes.Buffer
	// Level 1: Types sorted ascending (RT_ICON=3, RT_GROUP_ICON=14)
	writeResDir(&rsrc, 2)
	writeResDirEntry(&rsrc, rtIcon, offTypeIcon, true)
	writeResDirEntry(&rsrc, rtGroupIcon, offTypeGroup, true)

	// Level 2: RT_ICON IDs 1..N sorted ascending
	writeResDir(&rsrc, uint16(n))
	for i := 0; i < n; i++ {
		writeResDirEntry(&rsrc, uint16(i+1), offLangIcons[i], true)
	}

	// Level 2: RT_GROUP_ICON ID 1
	writeResDir(&rsrc, 1)
	writeResDirEntry(&rsrc, 1, offLangGroup, true)

	// Level 3: Language dirs pointing to IMAGE_RESOURCE_DATA_ENTRY (leaf, no high bit)
	for i := 0; i < n; i++ {
		writeResDir(&rsrc, 1)
		writeResDirEntry(&rsrc, langENU, offDataEntries+uint32(i)*16, false)
	}
	writeResDir(&rsrc, 1)
	writeResDirEntry(&rsrc, langENU, offDataEntries+uint32(n)*16, false)

	// IMAGE_RESOURCE_DATA_ENTRY table + collect COFF relocations for OffsetToData fields
	relocVAs := make([]uint32, 0, totalRes)
	for i := 0; i < totalRes; i++ {
		relocVAs = append(relocVAs, uint32(rsrc.Len()))
		_ = binary.Write(&rsrc, binary.LittleEndian, payloadOffsets[i]) // OffsetToData (RVA via reloc)
		_ = binary.Write(&rsrc, binary.LittleEndian, payloadSizes[i])   // Size
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0))         // CodePage
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0))         // Reserved
	}

	// Append 4-byte-padded payloads.
	rsrc.Write(payloads.Bytes())
	pad4(&rsrc)

	rsrcBytes := rsrc.Bytes()
	const (
		fileHeaderSize    = 20
		sectionHeaderSize = 40
		ptrToRawData      = fileHeaderSize + sectionHeaderSize
	)
	ptrToRelocs := uint32(ptrToRawData + len(rsrcBytes))
	ptrToSymTab := ptrToRelocs + uint32(len(relocVAs)*10)

	var out bytes.Buffer
	out.Grow(int(ptrToSymTab) + 18 + 4)

	// IMAGE_FILE_HEADER (20 bytes)
	_ = binary.Write(&out, binary.LittleEndian, machine)
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))   // NumberOfSections
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))   // TimeDateStamp (deterministic)
	_ = binary.Write(&out, binary.LittleEndian, ptrToSymTab) // PointerToSymbolTable
	_ = binary.Write(&out, binary.LittleEndian, uint32(1))   // NumberOfSymbols
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))   // SizeOfOptionalHeader
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))   // Characteristics

	// IMAGE_SECTION_HEADER (40 bytes)
	var secName [8]byte
	copy(secName[:], ".rsrc")
	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))                      // VirtualSize
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))                      // VirtualAddress
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(rsrcBytes)))         // SizeOfRawData
	_ = binary.Write(&out, binary.LittleEndian, uint32(ptrToRawData))           // PointerToRawData
	_ = binary.Write(&out, binary.LittleEndian, ptrToRelocs)                    // PointerToRelocations
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))                      // PointerToLinenumbers
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(relocVAs)))          // NumberOfRelocations
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))                      // NumberOfLinenumbers
	_ = binary.Write(&out, binary.LittleEndian, imageScnCntInitData|imageScnMemRead) // Characteristics

	// .rsrc raw data
	out.Write(rsrcBytes)

	// COFF relocations (10 bytes each)
	for _, va := range relocVAs {
		_ = binary.Write(&out, binary.LittleEndian, va)        // VirtualAddress
		_ = binary.Write(&out, binary.LittleEndian, uint32(0)) // SymbolTableIndex = 0 (.rsrc)
		_ = binary.Write(&out, binary.LittleEndian, relocType) // Type
	}

	// COFF symbol table (1 entry, 18 bytes)
	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))        // Value
	_ = binary.Write(&out, binary.LittleEndian, int16(1))         // SectionNumber (1-based)
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))        // Type
	out.WriteByte(imageSymClassStatic)                            // StorageClass
	out.WriteByte(0)                                              // NumberOfAuxSymbols

	// COFF string table (4 bytes: length of table including itself)
	_ = binary.Write(&out, binary.LittleEndian, uint32(4))

	return out.Bytes(), nil
}

func main() {
	icoPath := flag.String("ico", "", "Path to input .ico file")
	outPath := flag.String("out", "", "Path to output .syso COFF object file")
	arch := flag.String("arch", "amd64", "Target architecture: amd64, 386, or arm64")
	flag.Parse()

	if *icoPath == "" || *outPath == "" {
		fmt.Fprintln(os.Stderr, "usage: icosyso -ico <input.ico> -out <output.syso> [-arch amd64]")
		os.Exit(2)
	}

	raw, err := os.ReadFile(*icoPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read ico: %v\n", err)
		os.Exit(1)
	}
	coff, err := buildCOFF(raw, *arch)
	if err != nil {
		fmt.Fprintf(os.Stderr, "build syso: %v\n", err)
		os.Exit(1)
	}
	if dir := filepath.Dir(*outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			fmt.Fprintf(os.Stderr, "mkdir output dir: %v\n", err)
			os.Exit(1)
		}
	}
	if err := os.WriteFile(*outPath, coff, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "write syso: %v\n", err)
		os.Exit(1)
	}
}

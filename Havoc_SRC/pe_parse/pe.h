#pragma once

#include <Windows.h>

#include <stddef.h>

BOOL read_file_into_memory(LPCSTR file_path, BYTE **Buffer, DWORD *FileSize);

BOOL parse_dos_file(PBYTE Buffer, DWORD FileSize);

BOOL parse_nt_headers(PBYTE Buffer, DWORD FileSize);

BOOL parse_sections(PBYTE Buffer, DWORD FileSize);

BOOL pe_rva_to_file_offset(
    DWORD FileSize,
    const IMAGE_OPTIONAL_HEADER64 *OptionalHeader,
    const IMAGE_SECTION_HEADER *Sections,
    WORD NumberOfSections,
    DWORD Rva,
    size_t Length,
    DWORD *FileOffset);

BOOL pe_parse_imports(
    const BYTE *FileBuffer,
    DWORD FileSize,
    const IMAGE_OPTIONAL_HEADER64 *OptionalHeader,
    const IMAGE_SECTION_HEADER *Sections,
    WORD NumberOfSections);
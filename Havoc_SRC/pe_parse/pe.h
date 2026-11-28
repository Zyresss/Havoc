#pragma once

#include <Windows.h>

#include <stddef.h>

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
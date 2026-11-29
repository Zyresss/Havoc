#include <Windows.h>
#include <stdio.h>
#include <stddef.h>
#include "pe_parse/pe.h"
// for testing
int main(int argc, char *argv[])
{

    PBYTE Buffer = NULL;
    DWORD FileSize = 0;
    int exit_code = 1;

    if (argc != 2)
    {
        printf("Usage: %s <path_to_pe_file>\n", argv[0]);
        return 1;
    }

    if (!read_file_into_memory(argv[1], &Buffer, &FileSize))
    {
        return 1;
    }

    if (!parse_dos_file(Buffer, FileSize))
    {
        goto Cleanup;
    }

    if (!parse_nt_headers(Buffer, FileSize))
    {
        goto Cleanup;
    }

    if (!parse_sections(Buffer, FileSize))
    {
        goto Cleanup;
    }
    
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)Buffer;
    PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)(Buffer +dos->e_lfanew);
    PIMAGE_SECTION_HEADER sections = IMAGE_FIRST_SECTION(nt);

    if(!pe_parse_imports(
        Buffer,
        FileSize,
        &nt->OptionalHeader,
        sections,
        nt->FileHeader.NumberOfSections
    )){
        goto Cleanup;
    }
    
    exit_code = 0;

Cleanup:
    if (Buffer)
    {
        HeapFree(GetProcessHeap(), 0, Buffer);
    }
    return exit_code;
}

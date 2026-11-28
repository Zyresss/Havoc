#include "pe.h"
#include <stdio.h>

BOOL pe_parse_imports(
    const BYTE *FileBuffer,
    DWORD FileSize,
    const IMAGE_OPTIONAL_HEADER64 *OptionalHeader,
    const IMAGE_SECTION_HEADER *Sections,
    WORD NumberOfSections
) {
    const IMAGE_DATA_DIRECTORY *ImportDirectory;
    DWORD ImportFileOffset;
    
    if( FileBuffer == NULL || OptionalHeader == NULL || Sections == NULL) {
        printf("Invalid parameters to import parser.\n");
        return FALSE;
    }

    // Check if the import directory is present
    if(OptionalHeader->NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_IMPORT) {
        printf("No import directory present.\n");
        return FALSE;
    }

    ImportDirectory = &OptionalHeader->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];

    if(ImportDirectory->VirtualAddress == 0 && ImportDirectory->Size == 0) {
        printf("This pe has no import directory..\n");
        return FALSE;
    }

    if(ImportDirectory->VirtualAddress == 0 ||ImportDirectory->Size == 0) {
        printf("Import table as invalid RVA or size.\n");
        return FALSE;
    }

    if(!pe_rva_to_file_offset(
        FileSize,
        OptionalHeader,
        Sections,
        NumberOfSections,
        ImportDirectory->VirtualAddress,
        ImportDirectory->Size,
        &ImportFileOffset
    )) {
        printf("Import directory is outside the file.\n");
        return FALSE;
    }

    printf("Import directory RVA: 0x%X\n",
           ImportDirectory->VirtualAddress);
    printf("Import directory file offset: 0x%X\n",
           ImportFileOffset);
    printf("Import directory size: 0x%X\n",
           ImportDirectory->Size);

    return TRUE;

}
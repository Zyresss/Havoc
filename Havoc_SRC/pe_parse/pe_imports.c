#include "pe.h"
#include <stdio.h>
#include <string.h>

BOOL pe_parse_imports(
    const BYTE *FileBuffer,
    DWORD FileSize,
    const IMAGE_OPTIONAL_HEADER64 *OptionalHeader,
    const IMAGE_SECTION_HEADER *Sections,
    WORD NumberOfSections)
{
    const IMAGE_DATA_DIRECTORY *ImportDirectory;
    DWORD ImportFileOffset;

    if (FileBuffer == NULL || OptionalHeader == NULL || Sections == NULL)
    {
        printf("Invalid parameters to import parser.\n");
        return FALSE;
    }

    // Check if the import directory is present
    if (OptionalHeader->NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_IMPORT)
    {
        printf("No import directory present.\n");
        return TRUE;
    }

    ImportDirectory = &OptionalHeader->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];

    if (ImportDirectory->VirtualAddress == 0 && ImportDirectory->Size == 0)
    {
        printf("This pe has no import directory..\n");
        return TRUE;
    }

    if (ImportDirectory->VirtualAddress == 0 || ImportDirectory->Size == 0)
    {
        printf("Import table as invalid RVA or size.\n");
        return FALSE;
    }

    if (!pe_rva_to_file_offset(
            FileSize,
            OptionalHeader,
            Sections,
            NumberOfSections,
            ImportDirectory->VirtualAddress,
            ImportDirectory->Size,
            &ImportFileOffset))
    {
        printf("Import directory is outside the file.\n");
        return FALSE;
    }

    // printf("Import directory RVA: 0x%X\n",
    //        ImportDirectory->VirtualAddress);
    // printf("Import directory file offset: 0x%X\n",
    //        ImportFileOffset);
    // printf("Import directory size: 0x%X\n",
    //        ImportDirectory->Size);

    if (ImportDirectory->Size % sizeof(IMAGE_IMPORT_DESCRIPTOR) != 0)
    {
        // check if the size is an exact multiple of the size of IMAGE_IMPORT_DESCRIPTOR
        printf("Import directory size is not the whole number of descriptors.\n");
        return FALSE;
    }

    size_t descriptor_count = ImportDirectory->Size / sizeof(IMAGE_IMPORT_DESCRIPTOR);

    BOOL found_terminator = FALSE;

    for (size_t i = 0; i < descriptor_count; i++)
    {
        IMAGE_IMPORT_DESCRIPTOR descriptor;
        // copy one descriptor from the file buffer to the descriptor variable
        memcpy(&descriptor, FileBuffer + ImportFileOffset + i * sizeof(descriptor), sizeof(descriptor));

        if (descriptor.OriginalFirstThunk == 0 &&
            descriptor.TimeDateStamp == 0 &&
            descriptor.ForwarderChain == 0 &&
            descriptor.Name == 0 &&
            descriptor.FirstThunk == 0)
        {
            found_terminator = TRUE;
            break;
        }

        printf("Import Descriptor %zu:\n", i + 1);
        printf("    DLL name RVA:       0x%X\n", descriptor.Name);
        printf("    Original thunk RVA: 0x%X\n", descriptor.OriginalFirstThunk);
        printf("    First thunk RVA:    0x%X\n", descriptor.FirstThunk);
    }

    if( !found_terminator)
    {
        printf("No terminating import descriptor found.\n");
        return FALSE;
    }

    return TRUE;
}
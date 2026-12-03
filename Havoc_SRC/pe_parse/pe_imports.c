#include "pe.h"
#include <stdio.h>
#include <string.h>
#define MAX_IMPORT_DLL_NAME 512
#define MAX_IMPORT_THUNKS 65536

static BOOL read_ascii_string_rva(
    const BYTE *FileBuffer,
    DWORD FileSize,
    const IMAGE_OPTIONAL_HEADER64 *OptionalHeader,
    const IMAGE_SECTION_HEADER *Sections,
    WORD NumberOfSections,
    DWORD StringRva,
    char *Output,
    size_t OutputCapacity)
{

    if (FileBuffer == NULL || OptionalHeader == NULL ||
        Sections == NULL || Output == NULL || OutputCapacity == 0)
    {
        return FALSE;
    }

    Output[0] = '\0'; // Initialize output to empty string
    for (size_t i = 0; i < OutputCapacity; ++i)
    {
        ULONGLONG current_rva = (ULONGLONG)StringRva + i;
        DWORD file_offset;
        BYTE character;

        if (current_rva > MAXDWORD || !pe_rva_to_file_offset(
                                           FileSize,
                                           OptionalHeader,
                                           Sections,
                                           NumberOfSections,
                                           (DWORD)current_rva,
                                           // 1 for comfirming the byte is present
                                           1,
                                           &file_offset))
        {
            return FALSE;
        }

        character = FileBuffer[file_offset];

        if (character == '\0')
        {
            Output[i] = '\0';
            return TRUE;
        }

        // reject none ascii dll names
        if (character > 0x7F)
        {
            return FALSE;
        }

        Output[i] = (char)character;
    }

    Output[OutputCapacity - 1] = '\0';
    return FALSE;
}


static BOOL print_import_thunks(
    const BYTE *FileBuffer,
    DWORD FileSize,
    const IMAGE_OPTIONAL_HEADER64 *OptionalHeader,
    const IMAGE_SECTION_HEADER *Sections,
    WORD NumberOfSections,
    DWORD ThunkTableRva
) {
    for(size_t i = 0 ; i < MAX_IMPORT_THUNKS; ++i){
        ULONGLONG entry_rva = (ULONGLONG)ThunkTableRva + i * sizeof(ULONGLONG);
        DWORD entry_offset;
        ULONGLONG thunk_value;

        if(entry_rva > MAXDWORD || 
            !pe_rva_to_file_offset(
                FileSize,
                OptionalHeader,
                Sections,
                NumberOfSections,
                (DWORD)entry_rva,
                sizeof(ULONGLONG),
                &entry_offset
            )
        ) {
            printf("Thunk table is invalid or has no terminating entry.\n");
            return FALSE;
        }

        memcpy(&thunk_value, FileBuffer + entry_offset, sizeof(ULONGLONG));

        if(thunk_value == 0){
            // terminating entry
            return TRUE;
        }

        if(IMAGE_SNAP_BY_ORDINAL64(thunk_value)) {
            printf("    Import by ordinal: %u\n", (unsigned)IMAGE_ORDINAL64(thunk_value));
        } else {
            if(thunk_value > MAXDWORD) {
                printf("Invalid import-by-name RVA. \n");
                return FALSE;
            }

            ULONGLONG function_name_rva = thunk_value + offsetof(IMAGE_IMPORT_BY_NAME, Name);

            if(function_name_rva > MAXDWORD) {
                printf("Invalid import-by-name RVA. \n");
                return FALSE;
            }

            char function_name[MAX_IMPORT_DLL_NAME];

            if(!read_ascii_string_rva(
                FileBuffer,
                FileSize,
                OptionalHeader,
                Sections,
                NumberOfSections,
                (DWORD)function_name_rva,
                function_name,
                sizeof(function_name)
            )) {
                printf("Failed to read import-by-name string.\n");
                return FALSE;
            }

            printf("    Import by name: %s\n", function_name);
        }
    }

    printf("Thunk table exceeds the parser's entry limit.\n");
    return FALSE;
}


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

        char dll_name[MAX_IMPORT_DLL_NAME];
        if (descriptor.Name == 0 || !read_ascii_string_rva(
                                        FileBuffer,
                                        FileSize,
                                        OptionalHeader,
                                        Sections,
                                        NumberOfSections,
                                        descriptor.Name,
                                        dll_name,
                                        sizeof(dll_name)))
        {
            printf("Invalid or unterminated DLL name in import descriptor %zu.\n", i + 1);
            return FALSE;
        }

        printf("Import Descriptor %zu:\n", i + 1);
        printf("    DLL name:           %s\n", dll_name);
        printf("    Original thunk RVA: 0x%X\n", descriptor.OriginalFirstThunk);
        printf("    First thunk RVA:    0x%X\n", descriptor.FirstThunk);

        DWORD lookup_table_rva = descriptor.OriginalFirstThunk;

        if(lookup_table_rva == 0) {
            lookup_table_rva = descriptor.FirstThunk;
        }

        if(lookup_table_rva == 0 || 
            !print_import_thunks(
                FileBuffer,
                FileSize,
                OptionalHeader,
                Sections,
                NumberOfSections,
                lookup_table_rva
            )
        ) {
            printf("Failed to parse import thunks for descriptor %zu.\n", i + 1);
            return FALSE;
        }

    }

    if (!found_terminator)
    {
        printf("No terminating import descriptor found.\n");
        return FALSE;
    }

    return TRUE;
}
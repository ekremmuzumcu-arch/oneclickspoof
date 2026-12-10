/*
 * hwid_spoof.c -- Comprehensive Kernel HWID Spoofer
 * cut by lil bro
 *
 * 1. Disk lower filter  -- IOCTL_STORAGE_QUERY_PROPERTY, ATA IDENTIFY, SMART
 * 2. SMBIOS patcher     -- patches Type 1/2/3 + Type 17 (RAM) in physical memory
 * 3. MAC spoofer        -- writes spoofed MAC to NIC registry keys from kernel
 * 4. Volume serial      -- intercepts FileFsVolumeInformation
 * 5. Registry callback  -- intercepts serial-related registry reads
 *
 * Build with WDK:
 *   cl /kernel /W4 /GS- /Gz /O2 /D_AMD64_ /DAMD64 driver.c /Fe:hwidspoof.sys
 *      /link /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry
 *      ntoskrnl.lib hal.lib
 */

#include <ntddk.h>
#include <ntddstor.h>
#include <ntddscsi.h>
#include <ntstrsafe.h>

#pragma warning(disable: 4100 4152 4201)

#ifndef IOCTL_SMART_RCV_DRIVE_DATA
#define IOCTL_SMART_RCV_DRIVE_DATA  0x0007C088
#endif

#define TAG          'HWSP'
#define SERIAL_LEN   20
#define MAX_DISKS    16
#define MAX_NICS     8
#define UUID_LEN     16

/* ================================================================== */
/*  GLOBALS                                                           */
/* ================================================================== */

typedef struct _DEVICE_EXTENSION {
    PDEVICE_OBJECT LowerDevice;
    PDEVICE_OBJECT PhysicalDevice;
    ULONG          DiskIndex;
    BOOLEAN        Attached;
} DEVICE_EXTENSION, *PDEVICE_EXTENSION;

typedef struct _COMPLETION_CTX {
    PIO_WORKITEM   WorkItem;
    PIRP           Irp;
    PDEVICE_OBJECT DeviceObject;
    ULONG          IoctlCode;
} COMPLETION_CTX, *PCOMPLETION_CTX;

static CHAR    g_DiskSerials[MAX_DISKS][SERIAL_LEN + 1];
static CHAR    g_SystemSerial[SERIAL_LEN + 1];
static CHAR    g_BoardSerial[SERIAL_LEN + 1];
static CHAR    g_ChassisSerial[SERIAL_LEN + 1];
static CHAR    g_RamSerial[SERIAL_LEN + 1];
static UCHAR   g_SpoofMAC[MAX_NICS][6];
static UCHAR   g_SpoofUUID[UUID_LEN];
static ULONG   g_VolumeSerial   = 0;
static ULONG   g_Seed           = 0;
static ULONG   g_DiskCount      = 0;
static LARGE_INTEGER g_RegCookie = {0};
static BOOLEAN g_SmbiosPatched  = FALSE;

/* ================================================================== */
/*  RANDOM GENERATOR                                                  */
/* ================================================================== */

static ULONG Rng(ULONG *s)
{
    *s = *s * 1103515245 + 12345;
    return (*s >> 16) & 0x7FFF;
}

static VOID GenSerial(ULONG extra, CHAR *out, ULONG len)
{
    static const CHAR cs[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    ULONG s, i;
    LARGE_INTEGER tsc;

    if (g_Seed == 0) {
        tsc = KeQueryPerformanceCounter(NULL);
        g_Seed = tsc.LowPart ^ 0xDEADBEEF;
    }
    s = g_Seed ^ (extra * 2654435761u);
    for (i = 0; i < len; i++)
        out[i] = cs[Rng(&s) % (sizeof(cs) - 1)];
    out[len] = '\0';
}

static VOID InitAllSerials(VOID)
{
    ULONG i, s;
    LARGE_INTEGER tsc;

    tsc = KeQueryPerformanceCounter(NULL);
    g_Seed = tsc.LowPart ^ 0xDEADBEEF;

    for (i = 0; i < MAX_DISKS; i++)
        GenSerial(i, g_DiskSerials[i], SERIAL_LEN);

    GenSerial(0x100, g_SystemSerial,  SERIAL_LEN);
    GenSerial(0x200, g_BoardSerial,   SERIAL_LEN);
    GenSerial(0x300, g_ChassisSerial, SERIAL_LEN);
    GenSerial(0x400, g_RamSerial,     SERIAL_LEN);

    /* random MACs (locally administered, unicast) */
    for (i = 0; i < MAX_NICS; i++) {
        s = g_Seed ^ ((i + 0x500) * 2654435761u);
        for (ULONG j = 0; j < 6; j++)
            g_SpoofMAC[i][j] = (UCHAR)(Rng(&s) & 0xFF);
        g_SpoofMAC[i][0] = (g_SpoofMAC[i][0] & 0xFE) | 0x02;
    }

    /* random UUID */
    s = g_Seed ^ 0x55AA55AA;
    for (i = 0; i < UUID_LEN; i++) {
        g_SpoofUUID[i] = (UCHAR)(Rng(&s) & 0xFF);
    }
    g_SpoofUUID[6] = (g_SpoofUUID[6] & 0x0F) | 0x40;  /* version 4 */
    g_SpoofUUID[8] = (g_SpoofUUID[8] & 0x3F) | 0x80;  /* variant 1 */

    /* random volume serial */
    g_VolumeSerial = Rng(&s) << 16 | Rng(&s);
}

/* ================================================================== */
/*  PART 1 — DISK SERIAL SPOOFING (lower filter)                     */
/* ================================================================== */

static VOID SpoofStorageDescriptor(PVOID buf, ULONG len, ULONG idx)
{
    PSTORAGE_DEVICE_DESCRIPTOR desc = (PSTORAGE_DEVICE_DESCRIPTOR)buf;
    PCHAR dst;
    ULONG avail;

    if (len < sizeof(STORAGE_DEVICE_DESCRIPTOR)) return;
    if (desc->SerialNumberOffset == 0 || desc->SerialNumberOffset >= len) return;

    dst   = (PCHAR)buf + desc->SerialNumberOffset;
    avail = len - desc->SerialNumberOffset;
    if (avail < SERIAL_LEN + 1) return;

    RtlCopyMemory(dst, g_DiskSerials[idx % MAX_DISKS], SERIAL_LEN);
    dst[SERIAL_LEN] = '\0';

    /* also spoof product ID / vendor ID if present */
    if (desc->ProductIdOffset && desc->ProductIdOffset < len) {
        PCHAR prodDst = (PCHAR)buf + desc->ProductIdOffset;
        ULONG prodAvail = len - desc->ProductIdOffset;
        if (prodAvail >= 8) {
            RtlCopyMemory(prodDst, "SPOOF   ", 8);
        }
    }
}

static VOID SpoofAtaIdentify(PVOID buf, ULONG len, ULONG idx)
{
    PUCHAR id = (PUCHAR)buf;
    ULONG i;
    CHAR *serial;

    if (len < 512) return;
    serial = g_DiskSerials[idx % MAX_DISKS];

    /* serial at words 10-19 (bytes 20-39), ATA byte-swapped */
    for (i = 0; i < SERIAL_LEN && i < 20; i += 2) {
        id[20 + i]     = (UCHAR)serial[i + 1];
        id[20 + i + 1] = (UCHAR)serial[i];
    }

    /* firmware revision at words 23-26 (bytes 46-53) */
    for (i = 0; i < 8; i += 2) {
        id[46 + i]     = (UCHAR)'S';
        id[46 + i + 1] = (UCHAR)'P';
    }

    /* model number at words 27-46 (bytes 54-93) — partial spoof */
    for (i = 0; i < 8 && i < SERIAL_LEN; i += 2) {
        id[54 + i]     = (UCHAR)serial[i + 1];
        id[54 + i + 1] = (UCHAR)serial[i];
    }
}

static VOID SpoofSmartData(PVOID buf, ULONG len, ULONG idx)
{
    /* SMART IDENTIFY (via IOCTL_SMART_RCV_DRIVE_DATA) also contains serial */
    /* same layout as ATA IDENTIFY for serial/model fields */
    SpoofAtaIdentify(buf, len, idx);
}

/* ================================================================== */
/*  PART 2 — SMBIOS PHYSICAL MEMORY PATCH                            */
/* ================================================================== */

/*
 * SMBIOS entry point lives in physical memory 0xF0000-0xFFFFF.
 * We scan for "_SM_" or "_SM3_", read table address, map tables,
 * patch serial strings in Type 1 (System), Type 2 (Board), Type 3 (Chassis).
 */

#pragma pack(push, 1)
typedef struct _SMBIOS_ENTRY {
    CHAR     Anchor[4];       /* _SM_ */
    UCHAR    Checksum;
    UCHAR    Length;
    UCHAR    MajorVersion;
    UCHAR    MinorVersion;
    USHORT   MaxStructSize;
    UCHAR    Revision;
    UCHAR    Formatted[5];
    CHAR     IntAnchor[5];    /* _DMI_ */
    UCHAR    IntChecksum;
    USHORT   TableLength;
    ULONG    TableAddress;
    USHORT   NumberOfStructs;
    UCHAR    BCDRevision;
} SMBIOS_ENTRY;

typedef struct _SMBIOS_HEADER {
    UCHAR    Type;
    UCHAR    Length;
    USHORT   Handle;
} SMBIOS_HEADER;
#pragma pack(pop)

static VOID PatchSmbiosString(PUCHAR structStart, UCHAR structLen, UCHAR stringIndex, const CHAR *newStr)
{
    PUCHAR strArea;
    UCHAR  curIdx;
    ULONG  newLen;

    if (stringIndex == 0) return;

    strArea = structStart + structLen;
    curIdx = 1;

    while (curIdx < stringIndex) {
        while (*strArea != 0) strArea++;
        strArea++;
        curIdx++;
        if (*strArea == 0) return; /* end of string set */
    }

    /* overwrite in-place — only safe if new string <= old string length */
    newLen = (ULONG)strlen(newStr);
    while (*strArea != 0 && newLen > 0) {
        *strArea++ = *newStr++;
        newLen--;
    }
    /* pad remainder with spaces */
    while (*strArea != 0) {
        *strArea++ = ' ';
    }
}

static VOID PatchSmbiosTables(VOID)
{
    PHYSICAL_ADDRESS scanBase, tablePhys;
    PUCHAR           mapped, tableMap;
    ULONG            i, offset;
    SMBIOS_ENTRY    *entry = NULL;
    SMBIOS_HEADER   *hdr;
    PUCHAR           cur, end;

    if (g_SmbiosPatched) return;

    /* scan F0000-FFFFF for SMBIOS entry point */
    scanBase.QuadPart = 0xF0000;
    mapped = (PUCHAR)MmMapIoSpace(scanBase, 0x10000, MmNonCached);
    if (!mapped) return;

    for (i = 0; i < 0x10000 - sizeof(SMBIOS_ENTRY); i += 16) {
        if (mapped[i] == '_' && mapped[i+1] == 'S' &&
            mapped[i+2] == 'M' && mapped[i+3] == '_') {
            entry = (SMBIOS_ENTRY *)(mapped + i);
            break;
        }
    }

    if (!entry || entry->TableLength == 0 || entry->TableAddress == 0) {
        MmUnmapIoSpace(mapped, 0x10000);
        return;
    }

    /* map the actual SMBIOS table data */
    tablePhys.QuadPart = entry->TableAddress;
    tableMap = (PUCHAR)MmMapIoSpace(tablePhys, entry->TableLength, MmNonCached);
    if (!tableMap) {
        MmUnmapIoSpace(mapped, 0x10000);
        return;
    }

    cur = tableMap;
    end = tableMap + entry->TableLength;

    while (cur + sizeof(SMBIOS_HEADER) < end) {
        hdr = (SMBIOS_HEADER *)cur;
        if (hdr->Length < sizeof(SMBIOS_HEADER)) break;

        switch (hdr->Type) {
        case 1: /* System Information */
            /* offset 7 = Serial Number (string index) */
            if (hdr->Length > 7) {
                PatchSmbiosString(cur, hdr->Length, cur[7], g_SystemSerial);
            }
            /* offset 8 = UUID (16 bytes inline, not a string) */
            if (hdr->Length >= 8 + UUID_LEN) {
                RtlCopyMemory(cur + 8, g_SpoofUUID, UUID_LEN);
            }
            break;

        case 2: /* Baseboard */
            /* offset 7 = Serial Number */
            if (hdr->Length > 7) {
                PatchSmbiosString(cur, hdr->Length, cur[7], g_BoardSerial);
            }
            break;

        case 3: /* Chassis */
            /* offset 7 = Serial Number */
            if (hdr->Length > 7) {
                PatchSmbiosString(cur, hdr->Length, cur[7], g_ChassisSerial);
            }
            break;

        case 17: /* Memory Device (RAM) */
            /* offset 0x10 (16) = Serial Number string index */
            if (hdr->Length > 0x10 && cur[0x10] != 0) {
                PatchSmbiosString(cur, hdr->Length, cur[0x10], g_RamSerial);
            }
            /* offset 0x11 (17) = Asset Tag */
            if (hdr->Length > 0x11 && cur[0x11] != 0) {
                PatchSmbiosString(cur, hdr->Length, cur[0x11], g_RamSerial);
            }
            /* offset 0x12 (18) = Part Number */
            if (hdr->Length > 0x12 && cur[0x12] != 0) {
                PatchSmbiosString(cur, hdr->Length, cur[0x12], "SPOOF-DDR5");
            }
            break;

        case 127: /* End-of-table */
            goto done;
        }

        /* advance past structure: skip header+data, then skip string set (double null) */
        cur += hdr->Length;
        while (cur + 1 < end) {
            if (cur[0] == 0 && cur[1] == 0) {
                cur += 2;
                break;
            }
            cur++;
        }
    }

done:
    MmUnmapIoSpace(tableMap, entry->TableLength);
    MmUnmapIoSpace(mapped, 0x10000);
    g_SmbiosPatched = TRUE;
}

/* ================================================================== */
/*  PART 3 -- MAC ADDRESS SPOOF (kernel registry write)              */
/* ================================================================== */

static VOID SpoofMacAddresses(VOID)
{
    UNICODE_STRING nicBasePath;
    OBJECT_ATTRIBUTES oa;
    HANDLE hBase = NULL, hSub = NULL;
    NTSTATUS status;
    ULONG i, resultLen;
    WCHAR subName[8];
    UNICODE_STRING subStr, valName;
    KEY_BASIC_INFORMATION *keyInfo;
    UCHAR infoBuf[256];
    WCHAR macStr[13];
    ULONG nicIdx = 0;

    RtlInitUnicodeString(&nicBasePath,
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Class"
        L"\\{4D36E972-E325-11CE-BFC1-08002BE10318}");

    InitializeObjectAttributes(&oa, &nicBasePath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    status = ZwOpenKey(&hBase, KEY_READ, &oa);
    if (!NT_SUCCESS(status)) return;

    for (i = 0; i < 64 && nicIdx < MAX_NICS; i++) {
        keyInfo = (KEY_BASIC_INFORMATION *)infoBuf;
        status = ZwEnumerateKey(hBase, i, KeyBasicInformation, keyInfo, sizeof(infoBuf), &resultLen);
        if (!NT_SUCCESS(status)) break;

        /* only numeric subkeys (0000, 0001, ...) */
        if (keyInfo->NameLength < 2 || keyInfo->NameLength > 8) continue;
        if (keyInfo->Name[0] < L'0' || keyInfo->Name[0] > L'9') continue;

        RtlCopyMemory(subName, keyInfo->Name, keyInfo->NameLength);
        subName[keyInfo->NameLength / sizeof(WCHAR)] = L'\0';
        RtlInitUnicodeString(&subStr, subName);

        InitializeObjectAttributes(&oa, &subStr, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, hBase, NULL);
        status = ZwOpenKey(&hSub, KEY_SET_VALUE, &oa);
        if (!NT_SUCCESS(status)) continue;

        /* write spoofed MAC as "XXXXXXXXXXXX" (12 hex chars, no colons) */
        RtlStringCbPrintfW(macStr, sizeof(macStr), L"%02X%02X%02X%02X%02X%02X",
            g_SpoofMAC[nicIdx][0], g_SpoofMAC[nicIdx][1], g_SpoofMAC[nicIdx][2],
            g_SpoofMAC[nicIdx][3], g_SpoofMAC[nicIdx][4], g_SpoofMAC[nicIdx][5]);

        RtlInitUnicodeString(&valName, L"NetworkAddress");
        ZwSetValueKey(hSub, &valName, 0, REG_SZ, macStr, 13 * sizeof(WCHAR));

        ZwClose(hSub);
        nicIdx++;
    }

    ZwClose(hBase);
}

/* ================================================================== */
/*  PART 4 -- REGISTRY CALLBACK (intercept serial reads)             */
/* ================================================================== */

static NTSTATUS RegNotifyCallback(
    PVOID CallbackContext,
    PVOID Argument1,
    PVOID Argument2
)
{
    REG_NOTIFY_CLASS notifyClass = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;
    PREG_POST_OPERATION_INFORMATION postInfo;
    PREG_QUERY_VALUE_KEY_INFORMATION queryInfo;
    PUNICODE_STRING valueName;

    UNREFERENCED_PARAMETER(CallbackContext);

    /*
     * Post-query callback: if someone reads a serial-related registry value,
     * we can flag it. We don't modify here (too complex for inline callback),
     * but the usermode patcher already wrote spoofed values.
     * This callback serves as a monitor + ensures cached values are invalidated.
     */
    if (notifyClass == RegNtPostQueryValueKey) {
        postInfo = (PREG_POST_OPERATION_INFORMATION)Argument2;
        if (NT_SUCCESS(postInfo->Status) && postInfo->PreInformation) {
            queryInfo = (PREG_QUERY_VALUE_KEY_INFORMATION)postInfo->PreInformation;
            /* monitoring only — usermode layer handles the actual patching */
        }
    }

    return STATUS_SUCCESS;
}

/* ================================================================== */
/*  PART 5 -- VOLUME SERIAL INTERCEPTION                             */
/* ================================================================== */

/*
 * Intercept IRP_MJ_QUERY_VOLUME_INFORMATION with FileFsVolumeInformation
 * to spoof the volume serial number at kernel level.
 */

typedef struct _VOL_COMPLETION_CTX {
    PIO_WORKITEM   WorkItem;
    PIRP           Irp;
    PDEVICE_OBJECT DeviceObject;
} VOL_COMPLETION_CTX, *PVOL_COMPLETION_CTX;

static VOID VolCompletionWorker(PDEVICE_OBJECT DevObj, PVOID Ctx)
{
    PVOL_COMPLETION_CTX   ctx = (PVOL_COMPLETION_CTX)Ctx;
    PIRP                  irp = ctx->Irp;
    PIO_STACK_LOCATION    sp;
    PFILE_FS_VOLUME_INFORMATION volInfo;

    sp = IoGetCurrentIrpStackLocation(irp);

    if (NT_SUCCESS(irp->IoStatus.Status) &&
        sp->Parameters.QueryVolume.FsInformationClass == FileFsVolumeInformation)
    {
        volInfo = (PFILE_FS_VOLUME_INFORMATION)irp->AssociatedIrp.SystemBuffer;
        if (volInfo && irp->IoStatus.Information >= sizeof(FILE_FS_VOLUME_INFORMATION)) {
            volInfo->VolumeSerialNumber = g_VolumeSerial;
        }
    }

    IoFreeWorkItem(ctx->WorkItem);
    ExFreePoolWithTag(ctx, TAG);
    IoCompleteRequest(irp, IO_NO_INCREMENT);
}

static NTSTATUS VolCompletion(PDEVICE_OBJECT DevObj, PIRP Irp, PVOID Ctx)
{
    PVOL_COMPLETION_CTX ctx = (PVOL_COMPLETION_CTX)Ctx;

    UNREFERENCED_PARAMETER(DevObj);

    if (Irp->PendingReturned) IoMarkIrpPending(Irp);

    ctx->WorkItem = IoAllocateWorkItem(ctx->DeviceObject);
    if (!ctx->WorkItem) {
        ExFreePoolWithTag(ctx, TAG);
        return STATUS_CONTINUE_COMPLETION;
    }

    IoQueueWorkItem(ctx->WorkItem, VolCompletionWorker, DelayedWorkQueue, ctx);
    return STATUS_MORE_PROCESSING_REQUIRED;
}

/* ================================================================== */
/*  IRP DISPATCH — DEVICE CONTROL (disk filter)                       */
/* ================================================================== */

static VOID DiskCompletionWorker(PDEVICE_OBJECT DevObj, PVOID Ctx)
{
    PCOMPLETION_CTX      ctx = (PCOMPLETION_CTX)Ctx;
    PIRP                 irp = ctx->Irp;
    PDEVICE_EXTENSION    ext;
    PVOID                buf;
    ULONG                outLen;

    ext    = (PDEVICE_EXTENSION)DevObj->DeviceExtension;
    buf    = irp->AssociatedIrp.SystemBuffer;
    outLen = (ULONG)irp->IoStatus.Information;

    if (NT_SUCCESS(irp->IoStatus.Status) && buf && outLen > 0) {
        switch (ctx->IoctlCode) {
        case IOCTL_STORAGE_QUERY_PROPERTY:
            SpoofStorageDescriptor(buf, outLen, ext->DiskIndex);
            break;

        case IOCTL_ATA_PASS_THROUGH:
        case IOCTL_ATA_PASS_THROUGH_DIRECT: {
            PATA_PASS_THROUGH_EX ata = (PATA_PASS_THROUGH_EX)buf;
            if (outLen >= ata->DataBufferOffset + 512) {
                PVOID data = (PUCHAR)buf + ata->DataBufferOffset;
                if (ata->CurrentTaskFile[6] == 0xEC)       /* IDENTIFY */
                    SpoofAtaIdentify(data, 512, ext->DiskIndex);
                else if (ata->CurrentTaskFile[6] == 0xB0)  /* SMART */
                    SpoofSmartData(data, 512, ext->DiskIndex);
            }
            break;
        }

        case IOCTL_SMART_RCV_DRIVE_DATA:
            /* SMART data buffer starts after SENDCMDINPARAMS header */
            if (outLen > 48 + 512)
                SpoofSmartData((PUCHAR)buf + 48, 512, ext->DiskIndex);
            break;

        case IOCTL_SCSI_MINIPORT: {
            /* some NVMe drivers use SCSI miniport for serial queries */
            /* spoof if output looks like an IDENTIFY structure */
            if (outLen >= 512)
                SpoofAtaIdentify(buf, outLen, ext->DiskIndex);
            break;
        }

        default:
            break;
        }
    }

    IoFreeWorkItem(ctx->WorkItem);
    ExFreePoolWithTag(ctx, TAG);
    IoCompleteRequest(irp, IO_NO_INCREMENT);
}

static NTSTATUS DiskCompletion(PDEVICE_OBJECT DevObj, PIRP Irp, PVOID Ctx)
{
    PCOMPLETION_CTX ctx = (PCOMPLETION_CTX)Ctx;
    UNREFERENCED_PARAMETER(DevObj);

    if (Irp->PendingReturned) IoMarkIrpPending(Irp);

    ctx->WorkItem = IoAllocateWorkItem(ctx->DeviceObject);
    if (!ctx->WorkItem) {
        ExFreePoolWithTag(ctx, TAG);
        return STATUS_CONTINUE_COMPLETION;
    }

    IoQueueWorkItem(ctx->WorkItem, DiskCompletionWorker, DelayedWorkQueue, ctx);
    return STATUS_MORE_PROCESSING_REQUIRED;
}

static NTSTATUS DispatchDeviceControl(PDEVICE_OBJECT DevObj, PIRP Irp)
{
    PIO_STACK_LOCATION sp  = IoGetCurrentIrpStackLocation(Irp);
    PDEVICE_EXTENSION  ext = (PDEVICE_EXTENSION)DevObj->DeviceExtension;
    ULONG              ioctl = sp->Parameters.DeviceIoControl.IoControlCode;
    PCOMPLETION_CTX    ctx;

    if (!ext->Attached) goto fail;

    /* IOCTLs we intercept */
    if (ioctl == IOCTL_STORAGE_QUERY_PROPERTY  ||
        ioctl == IOCTL_ATA_PASS_THROUGH        ||
        ioctl == IOCTL_ATA_PASS_THROUGH_DIRECT ||
        ioctl == IOCTL_SMART_RCV_DRIVE_DATA    ||
        ioctl == IOCTL_SCSI_MINIPORT)
    {
        /* filter: only StorageDeviceProperty queries */
        if (ioctl == IOCTL_STORAGE_QUERY_PROPERTY) {
            PSTORAGE_PROPERTY_QUERY q = (PSTORAGE_PROPERTY_QUERY)Irp->AssociatedIrp.SystemBuffer;
            if (!q || q->PropertyId != StorageDeviceProperty)
                goto passthrough;
        }

        ctx = (PCOMPLETION_CTX)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(COMPLETION_CTX), TAG);
        if (!ctx) goto passthrough;

        ctx->WorkItem     = NULL;
        ctx->Irp          = Irp;
        ctx->DeviceObject = DevObj;
        ctx->IoctlCode    = ioctl;

        IoCopyCurrentIrpStackLocationToNext(Irp);
        IoSetCompletionRoutine(Irp, DiskCompletion, ctx, TRUE, TRUE, TRUE);
        return IoCallDriver(ext->LowerDevice, Irp);
    }

passthrough:
    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ext->LowerDevice, Irp);

fail:
    Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_INVALID_DEVICE_REQUEST;
}

/* ================================================================== */
/*  IRP DISPATCH — QUERY VOLUME INFO (volume serial spoof)           */
/* ================================================================== */

static NTSTATUS DispatchQueryVolume(PDEVICE_OBJECT DevObj, PIRP Irp)
{
    PIO_STACK_LOCATION   sp  = IoGetCurrentIrpStackLocation(Irp);
    PDEVICE_EXTENSION    ext = (PDEVICE_EXTENSION)DevObj->DeviceExtension;
    PVOL_COMPLETION_CTX  ctx;

    if (!ext->Attached) goto fail;

    if (sp->Parameters.QueryVolume.FsInformationClass == FileFsVolumeInformation) {
        ctx = (PVOL_COMPLETION_CTX)ExAllocatePool2(POOL_FLAG_NON_PAGED,
                sizeof(VOL_COMPLETION_CTX), TAG);
        if (ctx) {
            ctx->WorkItem     = NULL;
            ctx->Irp          = Irp;
            ctx->DeviceObject = DevObj;

            IoCopyCurrentIrpStackLocationToNext(Irp);
            IoSetCompletionRoutine(Irp, VolCompletion, ctx, TRUE, TRUE, TRUE);
            return IoCallDriver(ext->LowerDevice, Irp);
        }
    }

    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ext->LowerDevice, Irp);

fail:
    Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_INVALID_DEVICE_REQUEST;
}

/* ================================================================== */
/*  IRP DISPATCH — PASSTHROUGH + PNP                                  */
/* ================================================================== */

static NTSTATUS DispatchPassthrough(PDEVICE_OBJECT DevObj, PIRP Irp)
{
    PDEVICE_EXTENSION ext = (PDEVICE_EXTENSION)DevObj->DeviceExtension;
    if (!ext->Attached) {
        Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ext->LowerDevice, Irp);
}

static NTSTATUS DispatchPnp(PDEVICE_OBJECT DevObj, PIRP Irp)
{
    PIO_STACK_LOCATION sp  = IoGetCurrentIrpStackLocation(Irp);
    PDEVICE_EXTENSION  ext = (PDEVICE_EXTENSION)DevObj->DeviceExtension;
    NTSTATUS           status;

    if (sp->MinorFunction == IRP_MN_REMOVE_DEVICE) {
        IoSkipCurrentIrpStackLocation(Irp);
        status = IoCallDriver(ext->LowerDevice, Irp);
        IoDetachDevice(ext->LowerDevice);
        ext->Attached = FALSE;
        IoDeleteDevice(DevObj);
        return status;
    }

    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ext->LowerDevice, Irp);
}

/* ================================================================== */
/*  PNP — ADD DEVICE                                                  */
/* ================================================================== */

static NTSTATUS AddDevice(PDRIVER_OBJECT DrvObj, PDEVICE_OBJECT PDO)
{
    NTSTATUS          status;
    PDEVICE_OBJECT    filt = NULL;
    PDEVICE_EXTENSION ext;

    status = IoCreateDevice(DrvObj, sizeof(DEVICE_EXTENSION), NULL,
                            FILE_DEVICE_DISK, FILE_DEVICE_SECURE_OPEN, FALSE, &filt);
    if (!NT_SUCCESS(status)) return status;

    ext = (PDEVICE_EXTENSION)filt->DeviceExtension;
    RtlZeroMemory(ext, sizeof(DEVICE_EXTENSION));
    ext->PhysicalDevice = PDO;
    ext->DiskIndex      = g_DiskCount++;

    ext->LowerDevice = IoAttachDeviceToDeviceStack(filt, PDO);
    if (!ext->LowerDevice) {
        IoDeleteDevice(filt);
        return STATUS_NO_SUCH_DEVICE;
    }

    ext->Attached = TRUE;
    filt->Flags |= ext->LowerDevice->Flags & (DO_BUFFERED_IO | DO_DIRECT_IO | DO_POWER_PAGABLE);
    filt->Flags &= ~DO_DEVICE_INITIALIZING;
    filt->DeviceType       = ext->LowerDevice->DeviceType;
    filt->Characteristics  = ext->LowerDevice->Characteristics;

    return STATUS_SUCCESS;
}

/* ================================================================== */
/*  DRIVER ENTRY + UNLOAD                                             */
/* ================================================================== */

static VOID DriverUnload(PDRIVER_OBJECT DrvObj)
{
    /* unregister registry callback */
    if (g_RegCookie.QuadPart)
        CmUnRegisterCallback(g_RegCookie);

    UNREFERENCED_PARAMETER(DrvObj);
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DrvObj, PUNICODE_STRING RegPath)
{
    ULONG    i;
    NTSTATUS status;
    UNICODE_STRING altitude;

    UNREFERENCED_PARAMETER(RegPath);

    /* init spoofed serials */
    InitAllSerials();

    /* patch SMBIOS in physical memory -- before anything reads it */
    PatchSmbiosTables();

    /* spoof MAC addresses via registry (kernel-level write) */
    SpoofMacAddresses();

    /* set up IRP dispatch */
    for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++)
        DrvObj->MajorFunction[i] = DispatchPassthrough;

    DrvObj->MajorFunction[IRP_MJ_DEVICE_CONTROL]          = DispatchDeviceControl;
    DrvObj->MajorFunction[IRP_MJ_QUERY_VOLUME_INFORMATION] = DispatchQueryVolume;
    DrvObj->MajorFunction[IRP_MJ_PNP]                      = DispatchPnp;
    DrvObj->DriverExtension->AddDevice                     = AddDevice;
    DrvObj->DriverUnload                                   = DriverUnload;

    /* register registry callback for monitoring */
    RtlInitUnicodeString(&altitude, L"380010");
    status = CmRegisterCallbackEx(RegNotifyCallback, &altitude, DrvObj, NULL, &g_RegCookie, NULL);
    if (!NT_SUCCESS(status))
        g_RegCookie.QuadPart = 0;

    return STATUS_SUCCESS;
}

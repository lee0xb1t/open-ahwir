#include "driver.h"

#define VMCALL_TEST_POOL_TAG 'cVtN'
#define VMCALL_TEST_PAGE_SIZE 0x1000UL
#define VMCALL_TEST_RING_SIZE (64UL * 1024UL)
#define VMCALL_TEST_RING_MAGIC 0x4D454D4EUL
#define VMCALL_TEST_RING_ABI 1
#define VMCALL_TEST_RING_OPS 126
#define VMCALL_TEST_RING_DATA 0x1000
#define VMCALL_TEST_LOG_RECORD_SIZE 152UL
#define VMCALL_TEST_MAX_RANGES 256UL

typedef struct _VMCALL_TEST_MEM_RING_HEADER
{
    UINT32 Magic;
    UINT16 Abi;
    UINT16 Flags;
    UINT32 Capacity;
    UINT16 EntryCapacity;
    UINT16 Head;
    UINT16 Tail;
    UINT16 Reserved0;
    UINT32 Seq;
    UINT32 Error;
    UINT32 Reserved1;
    UINT64 Batches;
    UINT64 Ops;
    UINT64 Bytes;
    UINT64 RootTsc;
} VMCALL_TEST_MEM_RING_HEADER, *PVMCALL_TEST_MEM_RING_HEADER;

typedef struct _VMCALL_TEST_MEM_OP
{
    UINT16 Op;
    UINT16 Status;
    UINT32 Len;
    UINT64 Cr3;
    UINT64 Addr;
    UINT32 Off;
    UINT32 Aux;
} VMCALL_TEST_MEM_OP, *PVMCALL_TEST_MEM_OP;

typedef struct _VMCALL_TEST_MEM_SCAN_REQUEST
{
    UINT16 Abi;
    UINT8 Space;
    UINT8 Flags;
    UINT16 Status;
    UINT16 PatternLength;
    UINT16 MaxMatches;
    UINT16 Matches;
    UINT8 Done;
    UINT8 Reserved0[3];
    UINT64 Cursor;
    UINT64 End;
    UINT64 Cr3;
    UINT64 OutVa;
    UINT32 MaxBytes;
    UINT32 BudgetUs;
    UINT32 OutCapacity;
    UINT32 Scanned;
    UINT64 Tsc;
    UINT8 Pattern[64];
    UINT8 Mask[64];
} VMCALL_TEST_MEM_SCAN_REQUEST, *PVMCALL_TEST_MEM_SCAN_REQUEST;

typedef struct _VMCALL_TEST_PHYS_RANGE
{
    UINT64 Start;
    UINT64 Size;
} VMCALL_TEST_PHYS_RANGE, *PVMCALL_TEST_PHYS_RANGE;

typedef struct _VMCALL_TEST_MEM_STATS
{
    UINT32 Cpu;
    UINT32 Reserved;
    UINT64 Reads;
    UINT64 Writes;
    UINT64 Faults;
    UINT64 Scanned;
    UINT64 RootTsc;
} VMCALL_TEST_MEM_STATS, *PVMCALL_TEST_MEM_STATS;

C_ASSERT(sizeof(VMCALL_TEST_MEM_RING_HEADER) == 64);
C_ASSERT(sizeof(VMCALL_TEST_MEM_OP) == 32);
C_ASSERT(sizeof(VMCALL_TEST_MEM_SCAN_REQUEST) == 200);
C_ASSERT(sizeof(VMCALL_TEST_PHYS_RANGE) == 16);
C_ASSERT(sizeof(VMCALL_TEST_MEM_STATS) == 48);

static
VOID
VmcallTestRecordFailure(
    _Inout_ PNOUMEN_VMCALL_TEST_RESPONSE Response,
    _In_ NTSTATUS Status,
    _In_ UINT64 Reply,
    _In_ UINT64 Value
    )
{
    Response->Failures++;

    if (Response->Status == STATUS_SUCCESS) {
        Response->Status = Status;
    }

    Response->LastReply = Reply;
    Response->LastValue = Value;
}

static
BOOLEAN
VmcallTestCheck(
    _Inout_ PNOUMEN_VMCALL_TEST_RESPONSE Response,
    _In_ BOOLEAN Condition,
    _In_ NTSTATUS Status,
    _In_ UINT64 Reply,
    _In_ UINT64 Value
    )
{
    Response->Checks++;

    if (Condition) {
        return TRUE;
    }

    VmcallTestRecordFailure(Response, Status, Reply, Value);
    return FALSE;
}

static
BOOLEAN
VmcallTestIsZero(
    _In_reads_bytes_(Length) const VOID *Buffer,
    _In_ ULONG Length
    )
{
    const UCHAR *bytes = (const UCHAR *)Buffer;
    ULONG index;

    for (index = 0; index < Length; index++) {
        if (bytes[index] != 0) {
            return FALSE;
        }
    }

    return TRUE;
}

static
BOOLEAN
VmcallTestIsAll(
    _In_reads_bytes_(Length) const VOID *Buffer,
    _In_ ULONG Length,
    _In_ UCHAR Value
    )
{
    const UCHAR *bytes = (const UCHAR *)Buffer;
    ULONG index;

    for (index = 0; index < Length; index++) {
        if (bytes[index] != Value) {
            return FALSE;
        }
    }

    return TRUE;
}

static
BOOLEAN
VmcallTestGetRuntimeState(
    _In_ UINT64 Key,
    _Out_ PNOUMEN_RUNTIME_STATE State
    )
{
    UINT64 reply;

    RtlZeroMemory(State, sizeof(*State));
    reply = noumen_vmcall3(
        Key,
        NOUMEN_HYPERCALL_GET_RUNTIME_STATE,
        (UINT64)(ULONG_PTR)State,
        sizeof(*State),
        0);

    return reply == 0
        && State->Version == NOUMEN_RUNTIME_STATE_VERSION
        && State->Size == sizeof(*State);
}

static
BOOLEAN
VmcallTestLogs(
    _Inout_ PNOUMEN_VMCALL_TEST_RESPONSE Response,
    _In_ UINT64 Key
    )
{
    NOUMEN_VMCALL_RESULT before;
    NOUMEN_VMCALL_RESULT after;
    NOUMEN_VMCALL_RESULT flush;
    UCHAR records[4 * VMCALL_TEST_LOG_RECORD_SIZE];
    ULONG count;
    ULONG remaining;

    RtlZeroMemory(&before, sizeof(before));
    RtlZeroMemory(&after, sizeof(after));
    RtlZeroMemory(&flush, sizeof(flush));
    RtlZeroMemory(records, sizeof(records));

    NoumenHypercallLoggerInfo(Key, &before);
    VmcallTestCheck(
        Response,
        before.Rax >= before.R8 && before.R8 <= 512,
        STATUS_UNSUCCESSFUL,
        before.R8,
        before.Rax);
    VmcallTestCheck(
        Response,
        before.Rdx <= before.Rax,
        STATUS_UNSUCCESSFUL,
        before.Rdx,
        before.Rax);

    if (before.R8 == 0) {
        // No buffered messages yet; the zero-capacity probe still checks the
        // logger ABI but there is no record to copy.
        NoumenHypercallFlushLogs(Key, records, 0, &flush);
        VmcallTestCheck(
            Response,
            flush.Rax == 0,
            STATUS_UNSUCCESSFUL,
            flush.Rax,
            0);
        return Response->Failures == 0;
    }

    count = (ULONG)(before.R8 < 4 ? before.R8 : 4);
    NoumenHypercallFlushLogs(Key, records, count, &flush);

    VmcallTestCheck(
        Response,
        flush.Rax == count && flush.Rax <= before.R8,
        STATUS_UNSUCCESSFUL,
        flush.Rax,
        count);

    // Record zero must have been filled by the ring; ids are monotonic and
    // non-zero. The first 8 bytes are the record id.
    VmcallTestCheck(
        Response,
        *(const UINT64 *)records != 0,
        STATUS_UNSUCCESSFUL,
        *(const UINT64 *)records,
        0);

    NoumenHypercallLoggerInfo(Key, &after);
    remaining = (ULONG)(before.R8 - flush.Rax);

    VmcallTestCheck(
        Response,
        after.Rax == before.Rax
            && after.R8 == remaining
            && after.Rdx == before.Rdx,
        STATUS_UNSUCCESSFUL,
        after.R8,
        before.R8);

    return Response->Failures == 0;
}

static
BOOLEAN
VmcallTestExtraData(
    _Inout_ PNOUMEN_VMCALL_TEST_RESPONSE Response,
    _In_ UINT64 Key
    )
{
    UINT64 original;
    UINT64 first = 0x1122334455667788ULL;
    UINT64 second = 0xA5A5A5A55A5A5A5AULL;
    UINT64 value;
    UINT64 reply;

    original = NoumenHypercallGetExtraData(Key);
    reply = NoumenHypercallSetExtraData(Key, first);
    VmcallTestCheck(Response, reply == 0, STATUS_UNSUCCESSFUL, reply, first);

    value = NoumenHypercallGetExtraData(Key);
    VmcallTestCheck(Response, value == first, STATUS_UNSUCCESSFUL, value, first);

    reply = NoumenHypercallSetExtraData(Key, second);
    VmcallTestCheck(Response, reply == 0, STATUS_UNSUCCESSFUL, reply, second);

    value = NoumenHypercallGetExtraData(Key);
    VmcallTestCheck(Response, value == second, STATUS_UNSUCCESSFUL, value, second);

    reply = NoumenHypercallSetExtraData(Key, original);
    VmcallTestCheck(Response, reply == 0, STATUS_UNSUCCESSFUL, reply, original);

    value = NoumenHypercallGetExtraData(Key);
    VmcallTestCheck(
        Response,
        value == original,
        STATUS_UNSUCCESSFUL,
        value,
        original);

    return Response->Failures == 0;
}

static
BOOLEAN
VmcallTestSystemCr3(
    _Inout_ PNOUMEN_VMCALL_TEST_RESPONSE Response,
    _In_ UINT64 Key
    )
{
    UINT64 original;
    UINT64 value;
    UINT64 reply;

    original = NoumenHypercallGetSystemCr3(Key);
    VmcallTestCheck(
        Response,
        original != 0 && (original & 0xFFF) == 0,
        STATUS_UNSUCCESSFUL,
        original,
        0);

    reply = NoumenHypercallSetSystemCr3(Key, 0);
    VmcallTestCheck(Response, reply == 1, STATUS_UNSUCCESSFUL, reply, 0);

    value = NoumenHypercallGetSystemCr3(Key);
    VmcallTestCheck(
        Response,
        value == original,
        STATUS_UNSUCCESSFUL,
        value,
        original);

    reply = NoumenHypercallSetSystemCr3(Key, original);
    VmcallTestCheck(Response, reply == 0, STATUS_UNSUCCESSFUL, reply, original);

    value = NoumenHypercallGetSystemCr3(Key);
    VmcallTestCheck(
        Response,
        value == original,
        STATUS_UNSUCCESSFUL,
        value,
        original);

    return Response->Failures == 0;
}

static
BOOLEAN
VmcallTestReadSelf(
    _Inout_ PNOUMEN_VMCALL_TEST_RESPONSE Response,
    _In_ UINT64 Key,
    _In_ const NOUMEN_RUNTIME_STATE *State
    )
{
    PVOID buffer;
    NOUMEN_VMCALL_RESULT root;
    NOUMEN_VMCALL_RESULT ept;
    BOOLEAN hidden;

    if (g_NoumenHypervisor.Image.ImageBase == NULL ||
        g_NoumenHypervisor.Image.ImageSize < VMCALL_TEST_PAGE_SIZE) {
        VmcallTestRecordFailure(
            Response,
            STATUS_INVALID_DEVICE_STATE,
            0,
            0);
        return FALSE;
    }

    buffer = ExAllocatePoolWithTag(
        NonPagedPoolNx,
        VMCALL_TEST_PAGE_SIZE,
        VMCALL_TEST_POOL_TAG);
    if (buffer == NULL) {
        VmcallTestRecordFailure(
            Response,
            STATUS_INSUFFICIENT_RESOURCES,
            0,
            0);
        return FALSE;
    }

    RtlZeroMemory(&root, sizeof(root));
    RtlZeroMemory(&ept, sizeof(ept));
    RtlZeroMemory(buffer, VMCALL_TEST_PAGE_SIZE);

    NoumenHypercallReadSelf(Key, 0, buffer, &root);
    VmcallTestCheck(
        Response,
        root.Rax == VMCALL_TEST_PAGE_SIZE && !VmcallTestIsZero(buffer, VMCALL_TEST_PAGE_SIZE),
        STATUS_UNSUCCESSFUL,
        root.Rax,
        VMCALL_TEST_PAGE_SIZE);

    hidden = State != NULL && State->HideSelfGeneration != 0;
    RtlZeroMemory(buffer, VMCALL_TEST_PAGE_SIZE);
    NoumenHypercallReadSelfEpt(Key, 0, buffer, &ept);
    VmcallTestCheck(
        Response,
        ept.Rax == VMCALL_TEST_PAGE_SIZE,
        STATUS_UNSUCCESSFUL,
        ept.Rax,
        VMCALL_TEST_PAGE_SIZE);

    if (hidden) {
        VmcallTestCheck(
            Response,
            VmcallTestIsZero(buffer, VMCALL_TEST_PAGE_SIZE),
            STATUS_UNSUCCESSFUL,
            State->HideSelfGeneration,
            0);
    } else {
        // Without HideSelf the root and EPT views must be identical.
        RtlZeroMemory(buffer, VMCALL_TEST_PAGE_SIZE);
        NoumenHypercallReadSelf(Key, 0, buffer, &root);
        {
            PVOID eptBuffer = ExAllocatePoolWithTag(
                NonPagedPoolNx,
                VMCALL_TEST_PAGE_SIZE,
                VMCALL_TEST_POOL_TAG);

            if (eptBuffer == NULL) {
                VmcallTestRecordFailure(
                    Response,
                    STATUS_INSUFFICIENT_RESOURCES,
                    0,
                    0);
            } else {
                RtlZeroMemory(eptBuffer, VMCALL_TEST_PAGE_SIZE);
                NoumenHypercallReadSelfEpt(Key, 0, eptBuffer, &ept);
                VmcallTestCheck(
                    Response,
                    ept.Rax == VMCALL_TEST_PAGE_SIZE &&
                        RtlCompareMemory(buffer, eptBuffer, VMCALL_TEST_PAGE_SIZE) ==
                            VMCALL_TEST_PAGE_SIZE,
                    STATUS_UNSUCCESSFUL,
                    ept.Rax,
                    VMCALL_TEST_PAGE_SIZE);
                ExFreePoolWithTag(eptBuffer, VMCALL_TEST_POOL_TAG);
            }
        }
    }

    ExFreePoolWithTag(buffer, VMCALL_TEST_POOL_TAG);
    return Response->Failures == 0;
}

static
BOOLEAN
VmcallTestMemQuery(
    _Inout_ PNOUMEN_VMCALL_TEST_RESPONSE Response,
    _In_ UINT64 Key
    )
{
    NOUMEN_VMCALL_RESULT result;

    RtlZeroMemory(&result, sizeof(result));
    NoumenHypercallMemQuery(Key, &result);

    VmcallTestCheck(
        Response,
        result.Rax == 1,
        STATUS_UNSUCCESSFUL,
        result.Rax,
        1);
    VmcallTestCheck(
        Response,
        result.Rdx == VMCALL_TEST_RING_OPS,
        STATUS_UNSUCCESSFUL,
        result.Rdx,
        VMCALL_TEST_RING_OPS);
    VmcallTestCheck(
        Response,
        result.R8 == VMCALL_TEST_RING_OPS * 0x1000ULL,
        STATUS_UNSUCCESSFUL,
        result.R8,
        VMCALL_TEST_RING_OPS * 0x1000ULL);
    VmcallTestCheck(
        Response,
        result.R9 >= (1ULL << 32),
        STATUS_UNSUCCESSFUL,
        result.R9,
        0);

    return Response->Failures == 0;
}

static
BOOLEAN
VmcallTestMemMap(
    _Inout_ PNOUMEN_VMCALL_TEST_RESPONSE Response,
    _In_ UINT64 Key,
    _Out_opt_ PULONG EntryCount,
    _Out_opt_ PVMCALL_TEST_PHYS_RANGE *RangesOut
    )
{
    PVMCALL_TEST_PHYS_RANGE ranges;
    NOUMEN_VMCALL_RESULT result;
    ULONG index;
    ULONG count;

    ranges = ExAllocatePoolWithTag(
        NonPagedPoolNx,
        VMCALL_TEST_MAX_RANGES * sizeof(VMCALL_TEST_PHYS_RANGE),
        VMCALL_TEST_POOL_TAG);
    if (ranges == NULL) {
        VmcallTestRecordFailure(
            Response,
            STATUS_INSUFFICIENT_RESOURCES,
            0,
            0);
        return FALSE;
    }

    RtlZeroMemory(
        ranges,
        VMCALL_TEST_MAX_RANGES * sizeof(VMCALL_TEST_PHYS_RANGE));
    RtlZeroMemory(&result, sizeof(result));
    NoumenHypercallMemMap(Key, ranges, VMCALL_TEST_MAX_RANGES, &result);

    count = result.Rdx > VMCALL_TEST_MAX_RANGES
        ? VMCALL_TEST_MAX_RANGES
        : (ULONG)result.Rdx;
    VmcallTestCheck(
        Response,
        result.Rax <= VMCALL_TEST_MAX_RANGES &&
            result.Rax <= result.Rdx &&
            result.Rax == (result.Rdx > VMCALL_TEST_MAX_RANGES
                ? VMCALL_TEST_MAX_RANGES
                : result.Rdx),
        STATUS_UNSUCCESSFUL,
        result.Rax,
        result.Rdx);

    for (index = 0; index < count; index++) {
        if (ranges[index].Size == 0) {
            VmcallTestRecordFailure(
                Response,
                STATUS_UNSUCCESSFUL,
                result.Rax,
                index);
            break;
        }
    }

    if (EntryCount != NULL) {
        *EntryCount = count;
    }
    if (RangesOut != NULL) {
        *RangesOut = ranges;
    } else {
        ExFreePoolWithTag(ranges, VMCALL_TEST_POOL_TAG);
    }

    return Response->Failures == 0;
}

static
BOOLEAN
VmcallTestMemStats(
    _Inout_ PNOUMEN_VMCALL_TEST_RESPONSE Response,
    _In_ UINT64 Key
    )
{
    PVMCALL_TEST_MEM_STATS stats;
    NOUMEN_VMCALL_RESULT result;
    ULONG index;

    stats = ExAllocatePoolWithTag(
        NonPagedPoolNx,
        8 * sizeof(VMCALL_TEST_MEM_STATS),
        VMCALL_TEST_POOL_TAG);
    if (stats == NULL) {
        VmcallTestRecordFailure(
            Response,
            STATUS_INSUFFICIENT_RESOURCES,
            0,
            0);
        return FALSE;
    }

    RtlZeroMemory(stats, 8 * sizeof(VMCALL_TEST_MEM_STATS));
    RtlZeroMemory(&result, sizeof(result));
    NoumenHypercallMemStats(Key, stats, 8, &result);

    VmcallTestCheck(
        Response,
        result.Rax > 0 && result.Rax <= 8,
        STATUS_UNSUCCESSFUL,
        result.Rax,
        8);
    for (index = 0; index < (ULONG)result.Rax && index < 8; index++) {
        if (stats[index].Cpu >= 64) {
            VmcallTestRecordFailure(
                Response,
                STATUS_UNSUCCESSFUL,
                result.Rax,
                stats[index].Cpu);
            break;
        }
    }

    ExFreePoolWithTag(stats, VMCALL_TEST_POOL_TAG);
    return Response->Failures == 0;
}

static
BOOLEAN
VmcallTestMemBatch(
    _Inout_ PNOUMEN_VMCALL_TEST_RESPONSE Response,
    _In_ UINT64 Key
    )
{
    PUCHAR ring;
    PUCHAR source;
    PUCHAR target;
    PUCHAR physTarget;
    PVMCALL_TEST_MEM_RING_HEADER header;
    PVMCALL_TEST_MEM_OP ops;
    UINT64 cr3;
    UINT64 sourcePa;
    UINT64 targetPa;
    UINT64 physTargetPa;
    UINT64 processed;
    ULONG index;
    BOOLEAN ok = TRUE;

    ring = ExAllocatePoolWithTag(
        NonPagedPoolNx,
        VMCALL_TEST_RING_SIZE,
        VMCALL_TEST_POOL_TAG);
    source = ExAllocatePoolWithTag(
        NonPagedPoolNx,
        VMCALL_TEST_PAGE_SIZE,
        VMCALL_TEST_POOL_TAG);
    target = ExAllocatePoolWithTag(
        NonPagedPoolNx,
        VMCALL_TEST_PAGE_SIZE,
        VMCALL_TEST_POOL_TAG);
    physTarget = ExAllocatePoolWithTag(
        NonPagedPoolNx,
        VMCALL_TEST_PAGE_SIZE,
        VMCALL_TEST_POOL_TAG);

    if (ring == NULL || source == NULL || target == NULL || physTarget == NULL) {
        VmcallTestRecordFailure(
            Response,
            STATUS_INSUFFICIENT_RESOURCES,
            0,
            0);
        ok = FALSE;
        goto Cleanup;
    }

    RtlZeroMemory(ring, VMCALL_TEST_RING_SIZE);
    RtlZeroMemory(source, VMCALL_TEST_PAGE_SIZE);
    RtlZeroMemory(target, VMCALL_TEST_PAGE_SIZE);
    RtlZeroMemory(physTarget, VMCALL_TEST_PAGE_SIZE);

    for (index = 0; index < VMCALL_TEST_PAGE_SIZE; index++) {
        source[index] = (UCHAR)(0x40 + index);
        physTarget[index] = 0;
    }

    cr3 = __readcr3();
    sourcePa = MmGetPhysicalAddress(source).QuadPart;
    targetPa = MmGetPhysicalAddress(target).QuadPart;
    physTargetPa = MmGetPhysicalAddress(physTarget).QuadPart;

    header = (PVMCALL_TEST_MEM_RING_HEADER)ring;
    ops = (PVMCALL_TEST_MEM_OP)(ring + 0x40);

    header->Magic = VMCALL_TEST_RING_MAGIC;
    header->Abi = VMCALL_TEST_RING_ABI;
    header->Capacity = VMCALL_TEST_RING_SIZE;
    header->EntryCapacity = VMCALL_TEST_RING_OPS;
    header->Seq = 1;
    header->Tail = 5;

    // 0: read driver buffer through guest CR3.
    ops[0].Op = 0;
    ops[0].Len = 16;
    ops[0].Cr3 = cr3;
    ops[0].Addr = (UINT64)(ULONG_PTR)source;
    ops[0].Off = VMCALL_TEST_RING_DATA;

    // 1: write into a driver buffer.
    ops[1].Op = 1;
    ops[1].Len = 16;
    ops[1].Cr3 = cr3;
    ops[1].Addr = (UINT64)(ULONG_PTR)target;
    ops[1].Off = VMCALL_TEST_RING_DATA + 0x20;
    for (index = 0; index < 16; index++) {
        ring[VMCALL_TEST_RING_DATA + 0x20 + index] = (UCHAR)(0x90 + index);
    }

    // 2: read the source through its physical address.
    ops[2].Op = 2;
    ops[2].Len = 16;
    ops[2].Cr3 = 0;
    ops[2].Addr = sourcePa;
    ops[2].Off = VMCALL_TEST_RING_DATA + 0x40;

    // 3: write through a physical address.
    ops[3].Op = 3;
    ops[3].Len = 16;
    ops[3].Cr3 = 0;
    ops[3].Addr = physTargetPa;
    ops[3].Off = VMCALL_TEST_RING_DATA + 0x60;
    for (index = 0; index < 16; index++) {
        ring[VMCALL_TEST_RING_DATA + 0x60 + index] = (UCHAR)(0xC0 + index);
    }

    // 4: translate a driver VA.
    ops[4].Op = 4;
    ops[4].Len = 0;
    ops[4].Cr3 = cr3;
    ops[4].Addr = (UINT64)(ULONG_PTR)source;
    ops[4].Off = VMCALL_TEST_RING_DATA + 0x80;

    // Dry-run must process the first entry without changing head/payload.
    header->Tail = 1;
    processed = NoumenHypercallMemBatch(
        Key,
        (UINT64)(ULONG_PTR)ring,
        VMCALL_TEST_RING_SIZE,
        1);
    VmcallTestCheck(
        Response,
        processed == 1 && header->Head == 0 && header->Batches == 0,
        STATUS_UNSUCCESSFUL,
        processed,
        header->Head);

    header->Tail = 5;
    processed = NoumenHypercallMemBatch(
        Key,
        (UINT64)(ULONG_PTR)ring,
        VMCALL_TEST_RING_SIZE,
        0);
    VmcallTestCheck(
        Response,
        processed == 5 && header->Head == 5 && header->Batches == 1,
        STATUS_UNSUCCESSFUL,
        processed,
        header->Batches);

    for (index = 0; index < 5; index++) {
        if (ops[index].Status != 0) {
            VmcallTestRecordFailure(
                Response,
                STATUS_UNSUCCESSFUL,
                ops[index].Status,
                index);
        }
    }

    VmcallTestCheck(
        Response,
        RtlCompareMemory(
            ring + VMCALL_TEST_RING_DATA,
            source,
            16) == 16,
        STATUS_UNSUCCESSFUL,
        0,
        0);
    VmcallTestCheck(
        Response,
        RtlCompareMemory(
            target,
            ring + VMCALL_TEST_RING_DATA + 0x20,
            16) == 16,
        STATUS_UNSUCCESSFUL,
        0,
        0);
    VmcallTestCheck(
        Response,
        RtlCompareMemory(
            ring + VMCALL_TEST_RING_DATA + 0x40,
            source,
            16) == 16,
        STATUS_UNSUCCESSFUL,
        0,
        0);
    VmcallTestCheck(
        Response,
        RtlCompareMemory(
            physTarget,
            ring + VMCALL_TEST_RING_DATA + 0x60,
            16) == 16,
        STATUS_UNSUCCESSFUL,
        0,
        0);
    VmcallTestCheck(
        Response,
        *(const UINT64 *)(ring + VMCALL_TEST_RING_DATA + 0x80) == sourcePa,
        STATUS_UNSUCCESSFUL,
        0,
        sourcePa);

Cleanup:
    if (ring != NULL) {
        ExFreePoolWithTag(ring, VMCALL_TEST_POOL_TAG);
    }
    if (source != NULL) {
        ExFreePoolWithTag(source, VMCALL_TEST_POOL_TAG);
    }
    if (target != NULL) {
        ExFreePoolWithTag(target, VMCALL_TEST_POOL_TAG);
    }
    if (physTarget != NULL) {
        ExFreePoolWithTag(physTarget, VMCALL_TEST_POOL_TAG);
    }

    return ok && Response->Failures == 0;
}

static
BOOLEAN
VmcallTestMemScan(
    _Inout_ PNOUMEN_VMCALL_TEST_RESPONSE Response,
    _In_ UINT64 Key
    )
{
    PUCHAR buffer;
    UINT64 matches[4];
    VMCALL_TEST_MEM_SCAN_REQUEST request;
    UINT64 reply;
    UINT64 expected;
    static const UCHAR pattern[8] = {
        0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0
    };
    ULONG index;

    buffer = ExAllocatePoolWithTag(
        NonPagedPoolNx,
        VMCALL_TEST_PAGE_SIZE,
        VMCALL_TEST_POOL_TAG);
    if (buffer == NULL) {
        VmcallTestRecordFailure(
            Response,
            STATUS_INSUFFICIENT_RESOURCES,
            0,
            0);
        return FALSE;
    }

    RtlFillMemory(buffer, VMCALL_TEST_PAGE_SIZE, 0xAA);
    RtlCopyMemory(buffer + 0x800, pattern, sizeof(pattern));
    RtlZeroMemory(matches, sizeof(matches));
    RtlZeroMemory(&request, sizeof(request));

    request.Abi = 1;
    request.Space = 0;
    request.Flags = 1; // stop after first match
    request.PatternLength = (UINT16)sizeof(pattern);
    request.MaxMatches = 4;
    request.Cursor = (UINT64)(ULONG_PTR)buffer;
    request.End = request.Cursor + VMCALL_TEST_PAGE_SIZE;
    request.Cr3 = __readcr3();
    request.OutVa = (UINT64)(ULONG_PTR)matches;
    request.MaxBytes = VMCALL_TEST_PAGE_SIZE;
    request.BudgetUs = 200;
    request.OutCapacity = 4;
    RtlCopyMemory(request.Pattern, pattern, sizeof(pattern));
    for (index = 0; index < sizeof(pattern); index++) {
        request.Mask[index] = 0xFF;
    }

    reply = NoumenHypercallMemScan(
        Key,
        (UINT64)(ULONG_PTR)&request,
        sizeof(request));
    expected = (UINT64)(ULONG_PTR)(buffer + 0x800);

    VmcallTestCheck(
        Response,
        reply == 0 && request.Status == 0,
        STATUS_UNSUCCESSFUL,
        reply,
        request.Status);
    VmcallTestCheck(
        Response,
        request.Matches >= 1 && matches[0] == expected,
        STATUS_UNSUCCESSFUL,
        matches[0],
        expected);
    VmcallTestCheck(
        Response,
        request.Scanned > 0 && request.Tsc != 0,
        STATUS_UNSUCCESSFUL,
        request.Scanned,
        request.Tsc);

    ExFreePoolWithTag(buffer, VMCALL_TEST_POOL_TAG);
    return Response->Failures == 0;
}

static
BOOLEAN
VmcallTestSetPhysRange(
    _Inout_ PNOUMEN_VMCALL_TEST_RESPONSE Response,
    _In_ UINT64 Key,
    _In_ PVMCALL_TEST_PHYS_RANGE Ranges,
    _In_ ULONG Count
    )
{
    UINT64 reply;
    NOUMEN_VMCALL_RESULT after;

    reply = NoumenHypercallSetPhysMemoryRange(
        Key,
        (UINT64)(ULONG_PTR)Ranges,
        Count);
    VmcallTestCheck(
        Response,
        reply == Count,
        STATUS_UNSUCCESSFUL,
        reply,
        Count);

    RtlZeroMemory(&after, sizeof(after));
    NoumenHypercallMemMap(Key, Ranges, VMCALL_TEST_MAX_RANGES, &after);

    VmcallTestCheck(
        Response,
        after.Rdx == Count,
        STATUS_UNSUCCESSFUL,
        after.Rdx,
        Count);

    return Response->Failures == 0;
}

static
BOOLEAN
VmcallTestWinOffsets(
    _Inout_ PNOUMEN_VMCALL_TEST_RESPONSE Response,
    _In_ UINT64 Key
    )
{
    NOUMEN_WIN_OFFSETS offsets;
    UINT64 reply;

    RtlCopyMemory(
        &offsets,
        &g_NoumenHypervisor.KernelArgs.WinOffsets,
        sizeof(offsets));

    reply = NoumenHypercallSetWinOffsets(Key, &offsets, sizeof(offsets));
    VmcallTestCheck(Response, reply == 0, STATUS_UNSUCCESSFUL, reply, 0);

    reply = NoumenHypercallSetWinOffsets(Key, &offsets, sizeof(offsets) - 1);
    VmcallTestCheck(Response, reply == 1, STATUS_UNSUCCESSFUL, reply, 1);

    return Response->Failures == 0;
}

static
BOOLEAN
VmcallTestUnsupported(
    _Inout_ PNOUMEN_VMCALL_TEST_RESPONSE Response,
    _In_ UINT64 Key,
    _In_ ULONG Backend
    )
{
    static const UINT64 removed[] = {
        0x200, 0x201, 0x202, 0x204, 0x205, 0x206
    };
    static const UINT64 svmOnly[] = {
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A
    };
    NOUMEN_VMCALL_RESULT result;
    ULONG index;

    for (index = 0; index < sizeof(removed) / sizeof(removed[0]); index++) {
        RtlZeroMemory(&result, sizeof(result));
        noumen_vmcall_result(Key, removed[index], 0, 0, &result);
        VmcallTestCheck(
            Response,
            result.Rax == 3,
            STATUS_UNSUCCESSFUL,
            result.Rax,
            removed[index]);
    }

    if (Backend == 1) {
        for (index = 0; index < sizeof(svmOnly) / sizeof(svmOnly[0]); index++) {
            RtlZeroMemory(&result, sizeof(result));
            noumen_vmcall_result(Key, svmOnly[index], 0, 0, &result);
            VmcallTestCheck(
                Response,
                result.Rax == 3,
                STATUS_UNSUCCESSFUL,
                result.Rax,
                svmOnly[index]);
        }
    }

    return Response->Failures == 0;
}

NTSTATUS
NoumenVmcallTestRun(
    _In_ const NOUMEN_VMCALL_TEST_REQUEST *Request,
    _Out_ PNOUMEN_VMCALL_TEST_RESPONSE Response
    )
{
    NOUMEN_VMCALL_TEST_REQUEST request;
    NOUMEN_RUNTIME_STATE state;
    KAFFINITY previous;
    ULONG cpu;
    ULONG tests;
    ULONG failuresBefore;
    ULONG passed = 0;
    ULONG failed = 0;
    UINT64 key;
    NTSTATUS status;
    PVMCALL_TEST_PHYS_RANGE ranges = NULL;
    ULONG rangeCount = 0;
    BOOLEAN stateOk;

    if (Request == NULL || Response == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    request = *Request;
    RtlZeroMemory(Response, sizeof(*Response));
    Response->Version = NOUMEN_VMCALL_TEST_VERSION;
    Response->Status = STATUS_SUCCESS;

    tests = request.Tests == 0
        ? NOUMEN_VMCALL_TEST_ALL
        : (request.Tests & NOUMEN_VMCALL_TEST_ALL);
    if (tests == 0) {
        return STATUS_INVALID_PARAMETER;
    }

    Response->Tests = tests;
    status = NoumenHypervisorBeginHypercall(
        request.Processor,
        &previous,
        &cpu);
    if (!NT_SUCCESS(status)) {
        Response->Status = status;
        return status;
    }

    key = g_NoumenHypervisor.HypercallKey;
    stateOk = VmcallTestGetRuntimeState(key, &state);
    if (stateOk) {
        Response->Backend = state.Backend;
    } else {
        VmcallTestRecordFailure(
            Response,
            STATUS_UNSUCCESSFUL,
            0,
            0);
    }

    if ((tests & NOUMEN_VMCALL_TEST_EXTRA_DATA) != 0) {
        failuresBefore = Response->Failures;
        VmcallTestExtraData(Response, key);
        if (Response->Failures == failuresBefore) passed |= NOUMEN_VMCALL_TEST_EXTRA_DATA;
        else failed |= NOUMEN_VMCALL_TEST_EXTRA_DATA;
    }

    if ((tests & NOUMEN_VMCALL_TEST_SYSTEM_CR3) != 0) {
        failuresBefore = Response->Failures;
        VmcallTestSystemCr3(Response, key);
        if (Response->Failures == failuresBefore) passed |= NOUMEN_VMCALL_TEST_SYSTEM_CR3;
        else failed |= NOUMEN_VMCALL_TEST_SYSTEM_CR3;
    }

    if ((tests & NOUMEN_VMCALL_TEST_READ_SELF) != 0) {
        failuresBefore = Response->Failures;
        VmcallTestReadSelf(Response, key, stateOk ? &state : NULL);
        if (Response->Failures == failuresBefore) passed |= NOUMEN_VMCALL_TEST_READ_SELF;
        else failed |= NOUMEN_VMCALL_TEST_READ_SELF;
    }

    if ((tests & NOUMEN_VMCALL_TEST_MEM_QUERY) != 0) {
        failuresBefore = Response->Failures;
        VmcallTestMemQuery(Response, key);
        if (Response->Failures == failuresBefore) passed |= NOUMEN_VMCALL_TEST_MEM_QUERY;
        else failed |= NOUMEN_VMCALL_TEST_MEM_QUERY;
    }

    if ((tests & NOUMEN_VMCALL_TEST_MEM_MAP) != 0) {
        failuresBefore = Response->Failures;
        VmcallTestMemMap(Response, key, &rangeCount, &ranges);
        if (Response->Failures == failuresBefore) passed |= NOUMEN_VMCALL_TEST_MEM_MAP;
        else failed |= NOUMEN_VMCALL_TEST_MEM_MAP;
    }

    if ((tests & NOUMEN_VMCALL_TEST_MEM_STATS) != 0) {
        failuresBefore = Response->Failures;
        VmcallTestMemStats(Response, key);
        if (Response->Failures == failuresBefore) passed |= NOUMEN_VMCALL_TEST_MEM_STATS;
        else failed |= NOUMEN_VMCALL_TEST_MEM_STATS;
    }

    if ((tests & NOUMEN_VMCALL_TEST_MEM_BATCH) != 0) {
        failuresBefore = Response->Failures;
        VmcallTestMemBatch(Response, key);
        if (Response->Failures == failuresBefore) passed |= NOUMEN_VMCALL_TEST_MEM_BATCH;
        else failed |= NOUMEN_VMCALL_TEST_MEM_BATCH;
    }

    if ((tests & NOUMEN_VMCALL_TEST_MEM_SCAN) != 0) {
        failuresBefore = Response->Failures;
        VmcallTestMemScan(Response, key);
        if (Response->Failures == failuresBefore) passed |= NOUMEN_VMCALL_TEST_MEM_SCAN;
        else failed |= NOUMEN_VMCALL_TEST_MEM_SCAN;
    }

    if ((tests & NOUMEN_VMCALL_TEST_SET_PHYS_RANGE) != 0) {
        failuresBefore = Response->Failures;
        if (ranges == NULL && rangeCount == 0) {
            // Use the current table if MEM_MAP was not selected.
            VmcallTestMemMap(Response, key, &rangeCount, &ranges);
        }

        if (ranges == NULL) {
            VmcallTestRecordFailure(
                Response,
                STATUS_INSUFFICIENT_RESOURCES,
                0,
                0);
        } else {
            VmcallTestSetPhysRange(Response, key, ranges, rangeCount);
        }
        if (Response->Failures == failuresBefore) passed |= NOUMEN_VMCALL_TEST_SET_PHYS_RANGE;
        else failed |= NOUMEN_VMCALL_TEST_SET_PHYS_RANGE;
    }

    if ((tests & NOUMEN_VMCALL_TEST_WIN_OFFSETS) != 0) {
        failuresBefore = Response->Failures;
        VmcallTestWinOffsets(Response, key);
        if (Response->Failures == failuresBefore) passed |= NOUMEN_VMCALL_TEST_WIN_OFFSETS;
        else failed |= NOUMEN_VMCALL_TEST_WIN_OFFSETS;
    }

    if ((tests & NOUMEN_VMCALL_TEST_UNSUPPORTED) != 0) {
        failuresBefore = Response->Failures;
        VmcallTestUnsupported(Response, key, state.Backend);
        if (Response->Failures == failuresBefore) passed |= NOUMEN_VMCALL_TEST_UNSUPPORTED;
        else failed |= NOUMEN_VMCALL_TEST_UNSUPPORTED;
    }

    if ((tests & NOUMEN_VMCALL_TEST_LOGS) != 0) {
        failuresBefore = Response->Failures;
        VmcallTestLogs(Response, key);
        if (Response->Failures == failuresBefore) passed |= NOUMEN_VMCALL_TEST_LOGS;
        else failed |= NOUMEN_VMCALL_TEST_LOGS;
    }

    Response->Passed = passed;
    Response->Failed = failed;

    if (ranges != NULL) {
        ExFreePoolWithTag(ranges, VMCALL_TEST_POOL_TAG);
    }

    NoumenHypervisorEndHypercall(previous);

    return STATUS_SUCCESS;
}

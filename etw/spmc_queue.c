#include <windows.h>
#include "queue.h"
#include "etw.h"

//?==============================================================+
//?  This file implements a SPMC ring buffer queue for events.   |
//?--------------------------------------------------------------|
//?  Producer will push an ETW event to the queue directly, and  |
//?  the consumers parse the event, create and send the packet.  |
//?==============================================================+

WAKE_STATE g_Wake;
HANDLE g_EvtQueueWorkers[NUM_EVT_QUEUE_WORKERS];
volatile LONG g_StopEvtQueue = 0;

SPMC_EVENT_QUEUE g_StdEvtQueue  = {0};
SPMC_EVENT_QUEUE g_CritEvtQueue = {0};

// top level function that handles everything
void InitEventQueues() {
    InitSpmcEventQueue(&g_StdEvtQueue, &g_Wake, STD_EVT_QUEUE_SIZE);
    InitSpmcEventQueue(&g_CritEvtQueue, &g_Wake, CRIT_EVT_QUEUE_SIZE);

    int workersCreated = 0;
    for (int i = 0; i < NUM_EVT_QUEUE_WORKERS; i++) {
        g_EvtQueueWorkers[i] = CreateThread(
            NULL, 0, (LPTHREAD_START_ROUTINE)SpmcQueueWorker, NULL, 0, NULL);
        if (g_EvtQueueWorkers[i] == NULL) {
            //TODO: log error
            continue;
        }
        workersCreated++;
    }
    if (workersCreated == 0) {
        //TODO: log fatal error
        //TODO: respond somehow (restart? fallback?)
    }
}

void InitSpmcEventQueue(SPMC_EVENT_QUEUE* q, WAKE_STATE* wake, const size_t size) {
    q->tail = 0;
    q->head = 0;
    q->capacity = size;

    q->slotFree = (LONG*)malloc(q->capacity * sizeof(LONG));
    for (size_t i = 0; i < size; i++) q->slotFree[i] = 1;

    q->queue = (PEVENT_RECORD*)malloc(size * sizeof(PEVENT_RECORD));

    if (wake == NULL) {
        q->wakeState = (WAKE_STATE*)malloc(sizeof(WAKE_STATE));
        q->wakeState->sleepers = 0;
        q->wakeState->seq = 0;
    } else {
        q->wakeState = wake;
    }
}

void DestroySpmcEventQueue(SPMC_EVENT_QUEUE* q) {
    if (q == NULL) return;

    if (q->queue != NULL) {
        free(q->queue);
        q->queue = NULL;
    }
    if (q->slotFree != NULL) {
        free((void*)q->slotFree);
        q->slotFree = NULL;
    }
}

BOOL SpmcQueueIsEmpty(SPMC_EVENT_QUEUE* queue) {
    return queue->head == queue->tail;
}

BOOL BothQueuesEmpty() {
    return SpmcQueueIsEmpty(&g_StdEvtQueue) &&
        SpmcQueueIsEmpty(&g_CritEvtQueue);
}

int SpmcEnqueueEvent(SPMC_EVENT_QUEUE* q, PEVENT_RECORD event) {
    //* validate queue state
    if (q == NULL || q->queue == NULL || 
            q->wakeState == NULL || q->slotFree == NULL) {
        return ERROR_INVALID_QUEUE;
    }

    ULONG64 head = q->head;
    ULONG64 index = head % q->capacity;

    // previous lap's consumer not finished (or queue full)
    if (InterlockedCompareExchange(&q->slotFree[index], 0, 0) == 0) {
        return ERROR_FULL_QUEUE;
    }

    //* mark slot in use
    InterlockedExchange(&q->slotFree[index], 0);
    q->queue[index] = event;

    //* tell consumers item is ready
    InterlockedExchange64((volatile LONG64*)&q->head, head + 1);
    if (InterlockedCompareExchange(&q->wakeState->sleepers, 0, 0) > 0) {
        WakeByAddressSingle((PVOID)&q->wakeState->seq);
    }

    return SUCCESS;
}

int SpmcDequeueEvent(SPMC_EVENT_QUEUE* q, int retries) {
    //* validate queue state
    if (q == NULL || q->queue == NULL || q->slotFree == NULL) {
        return ERROR_INVALID_QUEUE;
    }

    ULONG64 tail, head;
    for (;;) {
        // read tail BEFORE head!
        tail = InterlockedCompareExchange64((volatile LONG64*)&q->tail, 0, 0);
        head = InterlockedCompareExchange64((volatile LONG64*)&q->head, 0, 0);
        if (tail == head) return ERROR_EMPTY_QUEUE;

        //* try to claim slot; if another consumer got it, retry
        if (InterlockedCompareExchange64((volatile LONG64*)&q->tail,
                tail + 1, tail) == (LONG64)tail) break;
    }


    //* get next packet (now owned by this consumer)
    ULONG64 index = tail % q->capacity;
    ProcessEventItem(q->queue[index], retries);
    
    //* release slot for use by producer
    InterlockedExchange(&q->slotFree[index], 1);

    return SUCCESS;
}

// Called by consumer to process a work item
// in the SPMC ring buffer queue for events.
int ProcessEventItem(PEVENT_RECORD event, int retries) {
    size_t packetSize;
    BYTE* packet = CreateEtwEventPacket(event, &packetSize);
    if (packet == NULL) return ERROR_FAILED_ALLOC;

    if (DEBUG_BUILD) PrintEventBasic(event);

    int ret = SendTelemetryPacket(
        hEtw, packet, packetSize, retries);
    free(packet);

    return ret;
}

void SpmcQueueWorker() {
    int retries = 10; //TODO: make this a constant in header
    for (;;) {
        // try to get a work item
        int ret = SpmcDequeueEvent(&g_CritEvtQueue, retries);
        if (ret != SUCCESS) ret = SpmcDequeueEvent(&g_StdEvtQueue, retries);
        if (ret == SUCCESS) continue;

        // spin briefly to see if work arrives
        for (int i = 0; i < 200 && BothQueuesEmpty(); i++) YieldProcessor();
        if (!BothQueuesEmpty()) continue;

        // queues are empty, check for stop signal
        if (InterlockedCompareExchange(&g_StopEvtQueue, 0, 0)) {
            if (BothQueuesEmpty()) return;
            continue;
        }

        // announce sleeping state
        InterlockedIncrement(&g_Wake.sleepers);
        LONG snap = InterlockedCompareExchange(&g_Wake.seq, 0, 0);

        // sleep only if still no work
        if (BothQueuesEmpty()) {
            WaitOnAddress(&g_Wake.seq, &snap, sizeof(snap), 100);
        }
        InterlockedDecrement(&g_Wake.sleepers);
    }
}

void RepairSpmcQueue(SPMC_EVENT_QUEUE* q, WAKE_STATE* w, const size_t cap) {
    if (q == NULL) {
        // special case to avoid null dereference
        InitSpmcEventQueue(q, w, cap);
        return;
    }

    if (q->queue != NULL) free(q->queue);
    if (q->slotFree != NULL) free(q->slotFree);

    InitSpmcEventQueue(q, w, cap);
    return;
}

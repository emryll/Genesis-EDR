#include <windows.h>
#include "queue.h"

//?==============================================================+
//?  This file implements a SPMC ring buffer queue for events.   |
//?--------------------------------------------------------------|
//?  Producer will push an ETW event to the queue directly, and  |
//?  the consumers parse the event, create and send the packet.  |
//?==============================================================+


int InitSpmcEventQueue(SPMC_EVENT_QUEUE* q, const size_t size) {
    q->tail = 0;
    q->head = 0;
    q->capacity = size;

    q->slotFree = (LONG*)malloc(q->capacity * sizeof(LONG));
    for (size_t i = 0; i < size; i++) q->slotFree[i] = 1;

    q->queue = (EVT_QUEUE_ENTRY*)malloc(size * sizeof(EVT_QUEUE_ENTRY*));
}

void DestroySpmcEventQueue(SPMC_EVENT_QUEUE* q) {
    if (q == NULL) return;

    if (q->queue != NULL) {
        free(q->queue);
        q->queue = NULL;
    }
    if (q->slotFree != NULL) {
        free(q->slotFree);
        q->slotFree = NULL;
    }
}

BOOL SpmcQueueIsEmpty(SPMC_EVENT_QUEUE* queue) {
    return queue->head == queue->tail;
}

int SpmcEnqueueEvent(SPMC_EVENT_QUEUE* q, PEVENT_RECORD event) {
    //* validate queue state
    if (queue == NULL || queue->queue == NULL || queue->slotFree == NULL) {
        return ERROR_INVALID_QUEUE;
    }

    ULONG64 head = queue->head;
    ULONG64 index = head % queue->capacity;

    // previous lap's consumer not finished (or queue full)
    if (InterlockedCompareExchange(&queue->slotFree[index], 0, 0) == 0) {
        return ERROR_FULL_QUEUE;
    }

    //* mark slot in use
    InterlockedExchange(&queue->slotFree[index], 0);
    InsertQueueItem(queue, item, index);
    //* tell consumers item is ready
    InterlockedExchange64((volatile LONG64*)&queue->head, head + 1);
    if (InterlockedCompareExchange(&queue->sleepers, 0, 0) > 0) {
        WakeByAddressSingle((PVOID)&queue->head);
    }

    return SUCCESS;
}

int SpmcDequeueEvent(SPMC_EVENT_QUEUE* q, int retries) {
    //* validate queue state
    if (queue == NULL || queue->queue == NULL || queue->slotFree == NULL) {
        return ERROR_INVALID_QUEUE;
    }

    ULONG64 tail, head;
    for (;;) {
        // read tail BEFORE head!
        tail = InterlockedCompareExchange64((volatile LONG64*)&queue->tail, 0, 0);
        head = InterlockedCompareExchange64((volatile LONG64*)&queue->head, 0, 0);
        if (tail == head) return ERROR_EMPTY_QUEUE;

        //* try to claim slot; if another consumer got it, retry
        if (InterlockedCompareExchange64((volatile LONG64*)&queue->tail,
                tail + 1, tail) == (LONG64)tail) break;
    }


    //* get next packet (now owned by this consumer)
    ULONG64 index = tail % queue->capacity;    
    ProcessQueueItem(queue, index, tail);
    
    //* release slot for use by producer
    InterlockedExchange(&queue->slotFree[index], 1);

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

void SpmcQueueWorker(HANDLE hPipe) {
    //TODO see claude
}

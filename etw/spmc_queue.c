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
    q->event = CreateEventA(NULL, TRUE, FALSE, NULL);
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
    if (q->event != NULL) {
        CloseHandle(q->event);
        q->event = NULL;
    }
}

int SpmcEnqueueEvent(SPMC_EVENT_QUEUE* q, PEVENT_RECORD event) {
    //TODO
}

int SpmcDequeueEvent(SPMC_EVENT_QUEUE* q, int retries) {
    //TODO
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
    HANDLE events[2] = {g_StdEvtQueue.event, g_CritEvtQueue.event};
    while(1) {
        WaitForMultipleObjects(2, events, FALSE, INFINITE);
        ResetEvent(g_CritEvtQueue.event);
        while(!SpmcQueueIsEmpty(g_CritEvtQueue)) {
            int result = SpmcDequeueEvent(g_CritEvtQueue);
            if (result != SUCCESS) {
                //TODO: log error
            }
        }
        ResetEvent(g_StdEvtQueue.event);
        while(!SpmcQueueIsEmpty(g_StdEvtQueue)) {
            int result = SpmcDequeueEvent(g_StdEvtQueue);
            if (result != SUCCESS) {
                //TODO: log error
            }
        }
    }
}

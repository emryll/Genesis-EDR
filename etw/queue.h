#ifndef QUEUE_H
#define QUEUE_H

#include <windows.h>
#include <evntcons.h>

#define SUCCESS 0
#define ERROR_INVALID_QUEUE 1
#define ERROR_FULL_QUEUE    2
#define ERROR_EMPTY_QUEUE   3
#define ERROR_FAILED_WRITE  4 
#define ERROR_PARTIAL_WRITE 5
#define ERROR_FAILED_ALLOC  6

#define CRIT_EVT_QUEUE_SIZE 10000
#define STD_EVT_QUEUE_SIZE 10000
#define NUM_EVT_QUEUE_WORKERS 8

typedef struct {
    volatile LONG seq;      // address to sleep on
    volatile LONG sleepers; // count of consumers sleeping
} WAKE_STATE;

typedef struct {
    size_t capacity;
    volatile ULONG64 head; // producer offset
    volatile ULONG64 tail; // consumer offset
    volatile LONG* slotFree;
    WAKE_STATE* wakeState;
    PEVENT_RECORD* queue; // array of pointers
} SPMC_EVENT_QUEUE;

extern WAKE_STATE g_Wake;
extern HANDLE g_EvtQueueWorkers[];
extern SPMC_EVENT_QUEUE g_StdEvtQueue;
extern SPMC_EVENT_QUEUE g_CritEvtQueue;
extern volatile LONG g_StopEvtQueue;

void InitEventQueues();
void RepairSpmcQueue(SPMC_EVENT_QUEUE*, const size_t);
void InitSpmcEventQueue(SPMC_EVENT_QUEUE*, WAKE_STATE*, const size_t);
void DestroySpmcEventQueue(SPMC_EVENT_QUEUE*);

int SpmcEnqueueEvent(SPMC_EVENT_QUEUE*, PEVENT_RECORD);
int SpmcDequeueEvent(SPMC_EVENT_QUEUE*, int);
int ProcessEventItem(PEVENT_RECORD, int);
void SpmcQueueWorker();

BOOL SpmcQueueIsEmpty(SPMC_EVENT_QUEUE*);
BOOL BothQueuesEmpty();


#endif
#pragma once
#include "freertos/FreeRTOS.h"
typedef struct shim_mutex *SemaphoreHandle_t;
SemaphoreHandle_t xSemaphoreCreateMutex(void);
BaseType_t xSemaphoreTake(SemaphoreHandle_t m, TickType_t ticks);   /* Aborts on a recursive take: a deadlock on the device */
BaseType_t xSemaphoreGive(SemaphoreHandle_t m);

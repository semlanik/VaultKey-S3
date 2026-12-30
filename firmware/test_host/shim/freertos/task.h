#pragma once
#include "freertos/FreeRTOS.h"
typedef struct shim_task *TaskHandle_t;
typedef void (*TaskFunction_t)(void *);
/* The body runs only when the test calls shim_run_tasks(). */
BaseType_t xTaskCreate(TaskFunction_t fn, const char *name, uint32_t stack, void *arg, UBaseType_t prio, TaskHandle_t *out);
void vTaskDelete(TaskHandle_t t);
void vTaskDelay(TickType_t ticks);
UBaseType_t uxTaskGetStackHighWaterMark(TaskHandle_t t);

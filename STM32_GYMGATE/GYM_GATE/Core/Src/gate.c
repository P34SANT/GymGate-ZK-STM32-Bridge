//
// Created by Peasant on 8/13/2026.
//

#include "gate.h"



mode_t gate_mode = AUTO;

void gate_init() {}

void gate_close() {
    HAL_GPIO_TogglePin( LED_GPIO_Port, LED_Pin );
    HAL_Delay(200);
    HAL_GPIO_TogglePin( LED_GPIO_Port, LED_Pin );
    HAL_Delay(200);
    HAL_GPIO_TogglePin( LED_GPIO_Port, LED_Pin );
    HAL_Delay(200);
    HAL_GPIO_TogglePin( LED_GPIO_Port, LED_Pin );
    HAL_Delay(200);
}

void gate_open() {
    HAL_GPIO_TogglePin( LED_GPIO_Port, LED_Pin );
    HAL_Delay(200);
    HAL_GPIO_TogglePin( LED_GPIO_Port, LED_Pin );
    HAL_Delay(200);
}


void gate_change_mode(mode_t new_mode) {
    gate_mode = new_mode;
}



void gate_change_direction() {}
//
// Created by Peasant on 8/13/2026.
//

#include "gate.h"

#include "usart.h"

#define GATE_CONTACT_MS 500

mode_t gate_mode = AUTO;

void gate_close() {
        if (gate_mode == MANUAL) {
        return;
    }


    HAL_GPIO_WritePin(Gate_close_GPIO_Port, Gate_close_Pin, GPIO_PIN_RESET);
    HAL_Delay(GATE_CONTACT_MS);
    HAL_GPIO_WritePin(Gate_close_GPIO_Port, Gate_close_Pin, GPIO_PIN_SET);


}



void gate_open() {
    if (gate_mode == MANUAL) {
        return;
    }

    HAL_GPIO_WritePin(Gate_open_GPIO_Port, Gate_open_Pin, GPIO_PIN_RESET);
    HAL_Delay(GATE_CONTACT_MS);
    HAL_GPIO_WritePin(Gate_open_GPIO_Port, Gate_open_Pin, GPIO_PIN_SET);


}

void gate_both() {
    HAL_GPIO_WritePin(Gate_open_GPIO_Port, Gate_open_Pin, GPIO_PIN_RESET);
    HAL_GPIO_WritePin(Gate_close_GPIO_Port, Gate_close_Pin, GPIO_PIN_RESET);
    HAL_Delay(GATE_CONTACT_MS);
    HAL_GPIO_WritePin(Gate_open_GPIO_Port, Gate_open_Pin, GPIO_PIN_SET);
    HAL_GPIO_WritePin(Gate_close_GPIO_Port, Gate_close_Pin, GPIO_PIN_SET);

}


void gate_change_mode(mode_t new_mode) {
    gate_mode = new_mode;
}



void gate_change_direction() {}
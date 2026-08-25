//
// Created by Peasant on 8/13/2026.
//

#ifndef GYM_GATE_GATE_H
#define GYM_GATE_GATE_H
#include "main.h"
typedef enum {
    MANUAL,
    AUTO,
}mode_t;

extern mode_t gate_mode ;

void gate_init() ;

void gate_close() ;

void gate_open() ;

void gate_both() ;

void gate_change_direction();

void gate_change_mode(mode_t new_mode) ;

#endif //GYM_GATE_GATE_H

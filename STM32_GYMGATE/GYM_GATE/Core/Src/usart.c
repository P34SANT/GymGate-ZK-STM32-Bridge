/* USER CODE BEGIN Header */
/**
  ******************************************************************************
  * @file    usart.c
  * @brief   This file provides code for the configuration
  *          of the USART instances.
  ******************************************************************************
  * @attention
  *
  * Copyright (c) 2026 STMicroelectronics.
  * All rights reserved.
  *
  * This software is licensed under terms that can be found in the LICENSE file
  * in the root directory of this software component.
  * If no LICENSE file comes with this software, it is provided AS-IS.
  *
  ******************************************************************************
  */

/* USER CODE END Header */
/* Includes ------------------------------------------------------------------*/
#include "usart.h"

/* USER CODE BEGIN 0 */
#include <string.h>
#define RX_BUFFER_SIZE 256



#define UART_TIMEOUT_MS 10

uint8_t process_buffer[RX_BUFFER_SIZE];

uint8_t rx_buffer[256];

DMA_Buffer_t DMA_RX_Buffer = {
  .buffer = rx_buffer,
  .huart = &huart1,
  .size = RX_BUFFER_SIZE,
  .read_index = 0,
  .f_ready_to_transfer = 0

};



uint8_t f_ready_to_process = 0 ;

uint8_t process_len = 0;

uint8_t available_len= 0;

/* USER CODE END 0 */

UART_HandleTypeDef huart1;
DMA_HandleTypeDef hdma_usart1_rx;

/* USART1 init function */

void MX_USART1_UART_Init(void)
{

  /* USER CODE BEGIN USART1_Init 0 */

  /* USER CODE END USART1_Init 0 */

  /* USER CODE BEGIN USART1_Init 1 */

  /* USER CODE END USART1_Init 1 */
  huart1.Instance = USART1;
  huart1.Init.BaudRate = 115200;
  huart1.Init.WordLength = UART_WORDLENGTH_8B;
  huart1.Init.StopBits = UART_STOPBITS_1;
  huart1.Init.Parity = UART_PARITY_NONE;
  huart1.Init.Mode = UART_MODE_TX_RX;
  huart1.Init.HwFlowCtl = UART_HWCONTROL_NONE;
  huart1.Init.OverSampling = UART_OVERSAMPLING_16;
  if (HAL_UART_Init(&huart1) != HAL_OK)
  {
    Error_Handler();
  }
  /* USER CODE BEGIN USART1_Init 2 */
  HAL_UARTEx_ReceiveToIdle_DMA(&huart1 , rx_buffer , 256);
  /* USER CODE END USART1_Init 2 */

}

void HAL_UART_MspInit(UART_HandleTypeDef* uartHandle)
{

  GPIO_InitTypeDef GPIO_InitStruct = {0};
  if(uartHandle->Instance==USART1)
  {
  /* USER CODE BEGIN USART1_MspInit 0 */

  /* USER CODE END USART1_MspInit 0 */
    /* USART1 clock enable */
    __HAL_RCC_USART1_CLK_ENABLE();

    __HAL_RCC_GPIOA_CLK_ENABLE();
    /**USART1 GPIO Configuration
    PA9     ------> USART1_TX
    PA10     ------> USART1_RX
    */
    GPIO_InitStruct.Pin = GPIO_PIN_9;
    GPIO_InitStruct.Mode = GPIO_MODE_AF_PP;
    GPIO_InitStruct.Speed = GPIO_SPEED_FREQ_HIGH;
    HAL_GPIO_Init(GPIOA, &GPIO_InitStruct);

    GPIO_InitStruct.Pin = GPIO_PIN_10;
    GPIO_InitStruct.Mode = GPIO_MODE_INPUT;
    GPIO_InitStruct.Pull = GPIO_NOPULL;
    HAL_GPIO_Init(GPIOA, &GPIO_InitStruct);

    /* USART1 DMA Init */
    /* USART1_RX Init */
    hdma_usart1_rx.Instance = DMA1_Channel5;
    hdma_usart1_rx.Init.Direction = DMA_PERIPH_TO_MEMORY;
    hdma_usart1_rx.Init.PeriphInc = DMA_PINC_DISABLE;
    hdma_usart1_rx.Init.MemInc = DMA_MINC_ENABLE;
    hdma_usart1_rx.Init.PeriphDataAlignment = DMA_PDATAALIGN_BYTE;
    hdma_usart1_rx.Init.MemDataAlignment = DMA_MDATAALIGN_BYTE;
    hdma_usart1_rx.Init.Mode = DMA_CIRCULAR;
    hdma_usart1_rx.Init.Priority = DMA_PRIORITY_LOW;
    if (HAL_DMA_Init(&hdma_usart1_rx) != HAL_OK)
    {
      Error_Handler();
    }

    __HAL_LINKDMA(uartHandle,hdmarx,hdma_usart1_rx);

    /* USART1 interrupt Init */
    HAL_NVIC_SetPriority(USART1_IRQn, 0, 0);
    HAL_NVIC_EnableIRQ(USART1_IRQn);
  /* USER CODE BEGIN USART1_MspInit 1 */

  /* USER CODE END USART1_MspInit 1 */
  }
}

void HAL_UART_MspDeInit(UART_HandleTypeDef* uartHandle)
{

  if(uartHandle->Instance==USART1)
  {
  /* USER CODE BEGIN USART1_MspDeInit 0 */

  /* USER CODE END USART1_MspDeInit 0 */
    /* Peripheral clock disable */
    __HAL_RCC_USART1_CLK_DISABLE();

    /**USART1 GPIO Configuration
    PA9     ------> USART1_TX
    PA10     ------> USART1_RX
    */
    HAL_GPIO_DeInit(GPIOA, GPIO_PIN_9|GPIO_PIN_10);

    /* USART1 DMA DeInit */
    HAL_DMA_DeInit(uartHandle->hdmarx);

    /* USART1 interrupt Deinit */
    HAL_NVIC_DisableIRQ(USART1_IRQn);
  /* USER CODE BEGIN USART1_MspDeInit 1 */

  /* USER CODE END USART1_MspDeInit 1 */
  }
}

/* USER CODE BEGIN 1 */
void HAL_UARTEx_RxEventCallback(UART_HandleTypeDef *huart,
                                uint16_t Size)
{
  if(huart->Instance == USART1)
  {
    DMA_RX_Buffer.f_ready_to_transfer = 1;
    //HAL_GPIO_TogglePin(LED_GPIO_Port, LED_Pin);
  }
}


void uart_parse () {
  if (f_ready_to_process == 1) {
    f_ready_to_process = 0;
    if ( (strncmp((char *)process_buffer , CMD_PING , sizeof(CMD_PING)) == 0)) {
      HAL_UART_Transmit(&huart1 , (uint8_t * )ACK , ACK_LEN , UART_TIMEOUT_MS );

      return;
    }
    if ( (strncmp((char *)process_buffer , CMD_CLOSE , sizeof(CMD_CLOSE)) == 0)) {
      HAL_UART_Transmit(&huart1 , (uint8_t * )ACK , ACK_LEN , UART_TIMEOUT_MS );
      gate_close();
      return;
    }
    if ( (strncmp((char *)process_buffer , CMD_ENTER , sizeof(CMD_ENTER)) == 0)) {
      HAL_UART_Transmit(&huart1 , (uint8_t * )ACK , ACK_LEN , UART_TIMEOUT_MS );
      gate_open();
      return;
    }
    if ( (strncmp((char *)process_buffer , CMD_MODE , sizeof(CMD_MODE)) == 0)) {
      if (gate_mode == MANUAL) {
        HAL_UART_Transmit(&huart1 , (uint8_t * )CMD_MANUAL , sizeof(CMD_MANUAL) - 2 , UART_TIMEOUT_MS );
      }else {
        HAL_UART_Transmit(&huart1 , (uint8_t * )CMD_AUTO , sizeof(CMD_AUTO) - 2 , UART_TIMEOUT_MS );
      }
      return;
    }
    if ( (strncmp((char *)process_buffer , CMD_MANUAL , sizeof(CMD_MANUAL)) == 0)) {
      HAL_UART_Transmit(&huart1 , (uint8_t * )ACK , ACK_LEN , UART_TIMEOUT_MS );
      gate_change_mode(MANUAL);
      return;
    }
    if ( (strncmp((char *)process_buffer , CMD_AUTO , sizeof(CMD_AUTO)) == 0)) {
      HAL_UART_Transmit(&huart1 , (uint8_t * )ACK , ACK_LEN , UART_TIMEOUT_MS );
      gate_change_mode(AUTO);
      return;
    }



  }


}

void uart_loop () {
  if (DMA_RX_Buffer.f_ready_to_transfer == 1) {

    available_len = available(&DMA_RX_Buffer);
    DMA_RX_Buffer.f_ready_to_transfer = 0;

    if (available_len > 0) {
      process_len = copy_to_process_buffer(&DMA_RX_Buffer , process_buffer , RX_BUFFER_SIZE - 1);
      //HAL_GPIO_TogglePin(LED_GPIO_Port , LED_Pin);
      f_ready_to_process = 1 ;

    }else{}
    uart_parse () ;

  }else{}

}

/* USER CODE END 1 */


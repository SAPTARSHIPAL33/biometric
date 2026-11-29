#pragma once

#include <windows.h>
#include <credentialprovider.h>

// Field indices for the standalone Biometric Unlock tile
enum BIOMETRIC_FIELD_ID
{
    BFI_TILE_IMAGE    = 0,
    BFI_TITLE         = 1,
    BFI_STATUS_TEXT   = 2,
    BFI_SUBMIT_BUTTON = 3,
    BFI_NUM_FIELDS    = 4
};

struct FIELD_STATE_PAIR
{
    CREDENTIAL_PROVIDER_FIELD_STATE state;
    CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE interactiveState;
};

// Shared field descriptors and default states
extern const CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR s_rgCredProvFieldDescriptors[BFI_NUM_FIELDS];
extern const FIELD_STATE_PAIR s_rgFieldStatePairs[BFI_NUM_FIELDS];

// Global DLL reference counter helpers (implemented in Dll.cpp)
void DllAddRef();
void DllRelease();

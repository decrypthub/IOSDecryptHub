#pragma once
#import <Foundation/Foundation.h>

// Sole current App-settings document. No old-schema coercion or partial defaults.
#define DH_APP_SETTINGS_VERSION 2
#define DH_APP_SETTINGS_MAX_BYTES (24 * 1024)
NSArray<NSString *> *DHAppSettingsSections(void);
NSDictionary *DHAppSettingsDefault(void);
NSDictionary *DHAppSettingsValidate(id value);
NSDictionary *DHAppSettingsImportSections(NSDictionary *current, id document, NSArray *sections);
NSDictionary *DHAppSpoofDefault(void);

// Pure draft generator. Never enables, persists, or applies App settings.
NSDictionary *DHDeviceProfileGenerate(void);

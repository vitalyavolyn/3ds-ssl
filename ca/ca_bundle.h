#ifndef CA_BUNDLE_H
#define CA_BUNDLE_H
typedef struct { unsigned offset, length; const char *name; } ca_bundle_entry;
extern const char ca_bundle_date[];
extern const unsigned ca_bundle_count;
extern const unsigned char ca_bundle_der[];
extern const ca_bundle_entry ca_bundle_entries[];
#endif

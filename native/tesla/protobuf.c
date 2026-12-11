#include "tesla.h"

#include <string.h>

static int read_varint(const uint8_t *data, size_t length, size_t *position,
                       uint64_t *out)
{
    uint64_t value = 0;
    unsigned int i;
    for (i = 0; i < 10; i++) {
        uint8_t byte;
        if (*position >= length) {
            return TESLA_ERR_TRUNCATED;
        }
        byte = data[(*position)++];
        if (i == 9 && (byte & 0xfe) != 0) {
            return TESLA_ERR_OVERFLOW;
        }
        value |= (uint64_t)(byte & 0x7f) << (i * 7);
        if ((byte & 0x80) == 0) {
            *out = value;
            return TESLA_OK;
        }
    }
    return TESLA_ERR_OVERFLOW;
}

void tesla_pb_init(tesla_pb_reader *reader, const void *data, size_t length)
{
    if (reader != 0) {
        reader->data = (const uint8_t *)data;
        reader->length = length;
        reader->offset = 0;
    }
}

int tesla_pb_next(tesla_pb_reader *reader, tesla_pb_field *field)
{
    size_t position;
    uint64_t tag;
    uint64_t integer;
    uint64_t number;
    uint8_t wire;
    int result;
    unsigned int i;

    if (reader == 0 || field == 0 ||
        (reader->data == 0 && reader->length != 0) ||
        reader->offset > reader->length) {
        return TESLA_ERR_ARGUMENT;
    }
    if (reader->offset == reader->length) {
        return 0;
    }
    position = reader->offset;
    result = read_varint(reader->data, reader->length, &position, &tag);
    if (result != TESLA_OK) {
        return result;
    }
    number = tag >> 3;
    wire = (uint8_t)(tag & 7);
    if (number == 0 || number > 0x1fffffff ||
        (wire != 0 && wire != 1 && wire != 2 && wire != 5)) {
        return TESLA_ERR_PROTO;
    }
    field->number = (uint32_t)number;
    field->wire_type = wire;
    switch (wire) {
    case 0:
        result = read_varint(reader->data, reader->length, &position, &integer);
        if (result != TESLA_OK) {
            return result;
        }
        field->value.varint = integer;
        break;
    case 1:
        if (reader->length - position < 8) {
            return TESLA_ERR_TRUNCATED;
        }
        integer = 0;
        for (i = 0; i < 8; i++) {
            integer |= (uint64_t)reader->data[position + i] << (i * 8);
        }
        position += 8;
        field->value.fixed64 = integer;
        break;
    case 2:
        result = read_varint(reader->data, reader->length, &position, &integer);
        if (result != TESLA_OK) {
            return result;
        }
        if (integer > (uint64_t)SIZE_MAX) {
            return TESLA_ERR_OVERFLOW;
        }
        if ((size_t)integer > reader->length - position) {
            return TESLA_ERR_TRUNCATED;
        }
        field->value.bytes.data = reader->data + position;
        field->value.bytes.length = (size_t)integer;
        position += (size_t)integer;
        break;
    default:
        if (reader->length - position < 4) {
            return TESLA_ERR_TRUNCATED;
        }
        integer = 0;
        for (i = 0; i < 4; i++) {
            integer |= (uint64_t)reader->data[position + i] << (i * 8);
        }
        position += 4;
        field->value.fixed32 = (uint32_t)integer;
        break;
    }
    reader->offset = position;
    return 1;
}

static int require_wire(const tesla_pb_field *field, uint8_t wire)
{
    if (field == 0) {
        return TESLA_ERR_ARGUMENT;
    }
    return field->wire_type == wire ? TESLA_OK : TESLA_ERR_PROTO;
}

int tesla_pb_uint32(const tesla_pb_field *field, uint32_t *out)
{
    int result = require_wire(field, 0);
    if (result != TESLA_OK || out == 0) {
        return out == 0 ? TESLA_ERR_ARGUMENT : result;
    }
    if (field->value.varint > UINT32_MAX) {
        return TESLA_ERR_OVERFLOW;
    }
    *out = (uint32_t)field->value.varint;
    return TESLA_OK;
}

static int32_t signed_low32(uint32_t value)
{
    if (value <= INT32_MAX) {
        return (int32_t)value;
    }
    return -1 - (int32_t)(UINT32_MAX - value);
}

int tesla_pb_int32(const tesla_pb_field *field, int32_t *out)
{
    uint64_t value;
    int result = require_wire(field, 0);
    if (result != TESLA_OK || out == 0) {
        return out == 0 ? TESLA_ERR_ARGUMENT : result;
    }
    value = field->value.varint;
    if (value > INT32_MAX && value < UINT64_C(0xffffffff80000000)) {
        return TESLA_ERR_OVERFLOW;
    }
    *out = signed_low32((uint32_t)value);
    return TESLA_OK;
}

int tesla_pb_sint32(const tesla_pb_field *field, int32_t *out)
{
    uint64_t value;
    uint64_t magnitude;
    int result = require_wire(field, 0);
    if (result != TESLA_OK || out == 0) {
        return out == 0 ? TESLA_ERR_ARGUMENT : result;
    }
    value = field->value.varint;
    if (value > UINT32_MAX) {
        return TESLA_ERR_OVERFLOW;
    }
    magnitude = value >> 1;
    if ((value & 1) == 0) {
        *out = (int32_t)magnitude;
    } else if (magnitude == INT32_MAX) {
        *out = INT32_MIN;
    } else {
        *out = -1 - (int32_t)magnitude;
    }
    return TESLA_OK;
}

int tesla_pb_fixed32(const tesla_pb_field *field, uint32_t *out)
{
    int result = require_wire(field, 5);
    if (result != TESLA_OK || out == 0) {
        return out == 0 ? TESLA_ERR_ARGUMENT : result;
    }
    *out = field->value.fixed32;
    return TESLA_OK;
}

int tesla_pb_bytes(const tesla_pb_field *field,
                   const uint8_t **data, size_t *length)
{
    int result = require_wire(field, 2);
    if (result != TESLA_OK || data == 0 || length == 0) {
        return (data == 0 || length == 0) ? TESLA_ERR_ARGUMENT : result;
    }
    *data = field->value.bytes.data;
    *length = field->value.bytes.length;
    return TESLA_OK;
}

static int parse_charge(const uint8_t *data, size_t length,
                        tesla_vehicle_data *out)
{
    tesla_pb_reader reader;
    tesla_pb_field field;
    int status;
    tesla_pb_init(&reader, data, length);
    while ((status = tesla_pb_next(&reader, &field)) == 1) {
        switch (field.number) {
        case 111:
            status = tesla_pb_fixed32(&field, &out->battery_range_bits);
            out->present |= TESLA_VEHICLE_BATTERY_RANGE;
            break;
        case 112:
            status = tesla_pb_fixed32(&field, &out->est_battery_range_bits);
            out->present |= TESLA_VEHICLE_EST_BATTERY_RANGE;
            break;
        case 113:
            status = tesla_pb_fixed32(&field, &out->ideal_battery_range_bits);
            out->present |= TESLA_VEHICLE_IDEAL_BATTERY_RANGE;
            break;
        case 114:
            status = tesla_pb_int32(&field, &out->battery_level);
            out->present |= TESLA_VEHICLE_BATTERY_LEVEL;
            break;
        case 115:
            status = tesla_pb_int32(&field, &out->usable_battery_level);
            out->present |= TESLA_VEHICLE_USABLE_BATTERY_LEVEL;
            break;
        default:
            status = TESLA_OK;
            break;
        }
        if (status != TESLA_OK) {
            return status;
        }
    }
    return status;
}

static int parse_climate(const uint8_t *data, size_t length,
                         tesla_vehicle_data *out)
{
    tesla_pb_reader reader;
    tesla_pb_field field;
    int status;
    tesla_pb_init(&reader, data, length);
    while ((status = tesla_pb_next(&reader, &field)) == 1) {
        if (field.number == 101) {
            status = tesla_pb_fixed32(&field, &out->inside_temp_bits);
            out->present |= TESLA_VEHICLE_INSIDE_TEMP;
        } else if (field.number == 102) {
            status = tesla_pb_fixed32(&field, &out->outside_temp_bits);
            out->present |= TESLA_VEHICLE_OUTSIDE_TEMP;
        } else {
            status = TESLA_OK;
        }
        if (status != TESLA_OK) {
            return status;
        }
    }
    return status;
}

static int parse_drive(const uint8_t *data, size_t length,
                       tesla_vehicle_data *out)
{
    tesla_pb_reader reader;
    tesla_pb_field field;
    int status;
    tesla_pb_init(&reader, data, length);
    while ((status = tesla_pb_next(&reader, &field)) == 1) {
        switch (field.number) {
        case 102:
            status = tesla_pb_uint32(&field, &out->speed);
            out->present |= TESLA_VEHICLE_SPEED;
            break;
        case 103:
            status = tesla_pb_int32(&field, &out->power);
            out->present |= TESLA_VEHICLE_POWER;
            break;
        case 106:
            status = tesla_pb_fixed32(&field, &out->speed_float_bits);
            out->present |= TESLA_VEHICLE_SPEED_FLOAT;
            break;
        default:
            status = TESLA_OK;
            break;
        }
        if (status != TESLA_OK) {
            return status;
        }
    }
    return status;
}

int tesla_vehicle_data_parse(const void *data, size_t length,
                             tesla_vehicle_data *out)
{
    tesla_pb_reader reader;
    tesla_pb_field field;
    int status;
    if (out == 0 || (data == 0 && length != 0)) {
        return TESLA_ERR_ARGUMENT;
    }
    memset(out, 0, sizeof *out);
    tesla_pb_init(&reader, data, length);
    while ((status = tesla_pb_next(&reader, &field)) == 1) {
        switch (field.number) {
        case 3:
            status = require_wire(&field, 2);
            if (status == TESLA_OK) {
                status = parse_charge(field.value.bytes.data,
                                      field.value.bytes.length, out);
            }
            break;
        case 4:
            status = require_wire(&field, 2);
            if (status == TESLA_OK) {
                status = parse_climate(field.value.bytes.data,
                                       field.value.bytes.length, out);
            }
            break;
        case 5:
            status = require_wire(&field, 2);
            if (status == TESLA_OK) {
                status = parse_drive(field.value.bytes.data,
                                     field.value.bytes.length, out);
            }
            break;
        default:
            status = TESLA_OK;
            break;
        }
        if (status != TESLA_OK) {
            return status;
        }
    }
    return status;
}

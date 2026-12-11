-- Tesla Universal Message protocol logic. Cryptography is supplied by the caller.
local M = {
    DOMAIN_VCSEC = 2,
    DOMAIN_INFOTAINMENT = 3,
    DOMAIN_VEHICLE_SECURITY = 2,
    FLAG_ENCRYPT_RESPONSE = 2,
    ROLE_VEHICLE_MONITOR = 5,
    SIGNATURE_TYPE_AES_GCM_PERSONALIZED = 5,
    SIGNATURE_TYPE_HMAC = 6,
    SIGNATURE_TYPE_AES_GCM_RESPONSE = 9,
    MILES_TO_KM = 1.609344,
}

local pb = {}
M.pb = pb

local function integer(value, name, minimum, maximum)
    assert(type(value) == "number" and math.type(value) == "integer", name .. " must be an integer")
    assert((not minimum or value >= minimum) and (not maximum or value <= maximum), name .. " out of range")
    return value
end

function pb.encode_varint(value)
    integer(value, "varint", 0)
    local out = {}
    repeat
        local byte = value & 0x7f
        value = value >> 7
        out[#out + 1] = string.char(byte | (value ~= 0 and 0x80 or 0))
    until value == 0
    return table.concat(out)
end

-- Protobuf int32 uses a sign-extended varint, not sint32/zig-zag encoding.
function pb.encode_int32(value)
    integer(value, "int32", -0x80000000, 0x7fffffff)
    if value >= 0 then return pb.encode_varint(value) end
    local out = {}
    for i = 1, 9 do
        local byte = value & 0x7f
        value = value >> 7
        out[i] = string.char(byte | 0x80)
    end
    out[10] = "\1" -- int32 is sign-extended to a 64-bit varint.
    return table.concat(out)
end

function pb.decode_varint(data, position)
    position = position or 1
    local value = 0
    for i = 0, 9 do
        local byte = data:byte(position + i)
        if not byte then return nil, "truncated_varint" end
        if i == 9 and byte > 1 then return nil, "varint_overflow" end
        value = value | ((byte & 0x7f) << (7 * i))
        if byte < 0x80 then return value, position + i + 1 end
    end
    return nil, "varint_overflow"
end

function pb.decode_int32(data, position)
    local value, next_position = pb.decode_varint(data, position)
    if value == nil then return nil, next_position end
    value = value & 0xffffffff
    if value >= 0x80000000 then value = value - 0x100000000 end
    return value, next_position
end

function pb.encode_fixed32(value)
    return string.pack("<I4", integer(value, "fixed32", 0, 0xffffffff))
end

function pb.decode_fixed32(data, position)
    position = position or 1
    if position < 1 or position + 3 > #data then return nil, "truncated_fixed32" end
    return string.unpack("<I4", data, position)
end

function pb.encode_bytes(value)
    assert(type(value) == "string", "bytes must be a string")
    return pb.encode_varint(#value) .. value
end

function pb.decode_bytes(data, position)
    local length, next_position = pb.decode_varint(data, position or 1)
    if length == nil then return nil, next_position end
    if length < 0 or next_position + length - 1 > #data then return nil, "truncated_bytes" end
    return data:sub(next_position, next_position + length - 1), next_position + length
end

function pb.key(field_number, wire_type)
    integer(field_number, "field_number", 1, 0x1fffffff)
    integer(wire_type, "wire_type", 0, 5)
    return pb.encode_varint((field_number << 3) | wire_type)
end

function pb.varint_field(field_number, value)
    return pb.key(field_number, 0) .. pb.encode_varint(value)
end

function pb.int32_field(field_number, value)
    return pb.key(field_number, 0) .. pb.encode_int32(value)
end

function pb.fixed32_field(field_number, value)
    return pb.key(field_number, 5) .. pb.encode_fixed32(value)
end

function pb.float_field(field_number, value)
    return pb.key(field_number, 5) .. string.pack("<f", value)
end

function pb.bytes_field(field_number, value)
    return pb.key(field_number, 2) .. pb.encode_bytes(value)
end

local function read_field(data, position)
    local key, next_position = pb.decode_varint(data, position)
    if key == nil then return nil, position, next_position end
    local field_number = key >> 3
    local wire_type = key & 7
    if field_number <= 0 then return nil, position, "invalid_field_number" end
    local value
    if wire_type == 0 then
        value, next_position = pb.decode_varint(data, next_position)
        if value == nil then return nil, position, next_position end
    elseif wire_type == 1 then
        if next_position + 7 > #data then return nil, position, "truncated_fixed64" end
        value = data:sub(next_position, next_position + 7)
        next_position = next_position + 8
    elseif wire_type == 2 then
        value, next_position = pb.decode_bytes(data, next_position)
        if value == nil then return nil, position, next_position end
    elseif wire_type == 5 then
        if next_position + 3 > #data then return nil, position, "truncated_fixed32" end
        value = data:sub(next_position, next_position + 3)
        next_position = next_position + 4
    else
        return nil, position, "unsupported_wire_type"
    end
    return {number = field_number, wire = wire_type, value = value}, next_position
end
pb.read_field = read_field

local expected_wire = {varint = 0, uint32 = 0, int32 = 0, bytes = 2, message = 2, fixed32 = 5, float = 5}

local function decode_message(data, specification)
    if type(data) ~= "string" then return nil, "protobuf_must_be_string" end
    local output, oneof_seen, position = {}, {}, 1
    while position <= #data do
        local field, next_position, decode_error = read_field(data, position)
        if not field then return nil, decode_error end
        position = next_position
        local rule = specification[field.number]
        if rule then
            if field.wire ~= expected_wire[rule[2]] then return nil, "invalid_wire_type" end
            if rule.oneof then
                if oneof_seen[rule.oneof] and oneof_seen[rule.oneof] ~= rule[1] then
                    return nil, "conflicting_oneof"
                end
                oneof_seen[rule.oneof] = rule[1]
            end
            local value = field.value
            if rule[2] == "uint32" then
                value = value & 0xffffffff
            elseif rule[2] == "int32" then
                value = value & 0xffffffff
                if value >= 0x80000000 then value = value - 0x100000000 end
            elseif rule[2] == "fixed32" then
                value = string.unpack("<I4", value)
            elseif rule[2] == "float" then
                value = string.unpack("<f", value)
            elseif rule[2] == "message" then
                local nested_error
                value, nested_error = rule.decode(value)
                if value == nil then return nil, nested_error end
            end
            output[rule[1]] = value
        end
    end
    return output
end

local destination_spec = {
    [1] = {"domain", "uint32", oneof = "sub_destination"},
    [2] = {"routing_address", "bytes", oneof = "sub_destination"},
}

local function decode_destination(data)
    return decode_message(data, destination_spec)
end

local function encode_destination(value)
    if value.domain ~= nil then return pb.varint_field(1, value.domain) end
    if value.routing_address ~= nil then return pb.bytes_field(2, value.routing_address) end
    error("destination missing", 3)
end

local gcm_personal_spec = {
    [1] = {"epoch", "bytes"}, [2] = {"nonce", "bytes"}, [3] = {"counter", "uint32"},
    [4] = {"expires_at", "fixed32"}, [5] = {"tag", "bytes"},
}
local gcm_response_spec = {
    [1] = {"nonce", "bytes"}, [2] = {"counter", "uint32"}, [3] = {"tag", "bytes"},
}
local hmac_tag_spec = {[1] = {"tag", "bytes"}}
local identity_spec = {[1] = {"public_key", "bytes", oneof = "identity"}, [3] = {"handle", "uint32", oneof = "identity"}}

local function decode_gcm_personal(data)
    local value, decode_error = decode_message(data, gcm_personal_spec)
    if value then value.counter, value.expires_at = value.counter or 0, value.expires_at or 0 end
    return value, decode_error
end
local function decode_gcm_response(data)
    local value, decode_error = decode_message(data, gcm_response_spec)
    if value then value.counter = value.counter or 0 end
    return value, decode_error
end
local function decode_hmac_tag(data) return decode_message(data, hmac_tag_spec) end
local function decode_identity(data) return decode_message(data, identity_spec) end

local signature_spec = {
    [1] = {"signer_identity", "message", decode = decode_identity},
    [5] = {"aes_gcm_personalized_data", "message", oneof = "sig_type", decode = decode_gcm_personal},
    [6] = {"session_info_tag", "message", oneof = "sig_type", decode = decode_hmac_tag},
    [9] = {"aes_gcm_response_data", "message", oneof = "sig_type", decode = decode_gcm_response},
}
local status_spec = {[1] = {"operation_status", "uint32"}, [2] = {"signed_message_fault", "uint32"}}
local hello_spec = {[1] = {"public_key", "bytes"}, [2] = {"challenge", "bytes"}}

local function decode_signature(data) return decode_message(data, signature_spec) end
local function decode_status(data)
    local value, decode_error = decode_message(data, status_spec)
    if value then
        value.operation_status = value.operation_status or 0
        value.signed_message_fault = value.signed_message_fault or 0
    end
    return value, decode_error
end
local function decode_hello(data) return decode_message(data, hello_spec) end

local routable_spec = {
    [6] = {"to_destination", "message", decode = decode_destination},
    [7] = {"from_destination", "message", decode = decode_destination},
    [10] = {"protobuf_message_as_bytes", "bytes", oneof = "payload"},
    [12] = {"signed_message_status", "message", decode = decode_status},
    [13] = {"signature_data", "message", oneof = "sub_sig_data", decode = decode_signature},
    [14] = {"session_info_request", "message", oneof = "payload", decode = decode_hello},
    [15] = {"session_info", "bytes", oneof = "payload"},
    [50] = {"request_uuid", "bytes"}, [51] = {"uuid", "bytes"}, [52] = {"flags", "uint32"},
}

function M.decode_routable_message(data)
    local value, decode_error = decode_message(data, routable_spec)
    if not value then return nil, decode_error end
    value.flags = value.flags or 0
    if not value.signed_message_status then
        value.signed_message_status = {operation_status = 0, signed_message_fault = 0}
    end
    return value
end

local function encode_gcm_personal(value)
    local out = {}
    if value.epoch ~= nil then out[#out + 1] = pb.bytes_field(1, value.epoch) end
    if value.nonce ~= nil then out[#out + 1] = pb.bytes_field(2, value.nonce) end
    if value.counter and value.counter ~= 0 then out[#out + 1] = pb.varint_field(3, value.counter) end
    if value.expires_at and value.expires_at ~= 0 then out[#out + 1] = pb.fixed32_field(4, value.expires_at) end
    if value.tag ~= nil then out[#out + 1] = pb.bytes_field(5, value.tag) end
    return table.concat(out)
end

local function encode_signature(value)
    local out = {}
    if value.signer_identity then
        local identity = value.signer_identity
        local encoded
        if identity.public_key ~= nil then encoded = pb.bytes_field(1, identity.public_key)
        elseif identity.handle ~= nil then encoded = pb.varint_field(3, identity.handle)
        else error("signer identity missing", 3) end
        out[#out + 1] = pb.bytes_field(1, encoded)
    end
    if value.aes_gcm_personalized_data then
        out[#out + 1] = pb.bytes_field(5, encode_gcm_personal(value.aes_gcm_personalized_data))
    elseif value.session_info_tag then
        out[#out + 1] = pb.bytes_field(6, pb.bytes_field(1, value.session_info_tag.tag))
    elseif value.aes_gcm_response_data then
        local response = value.aes_gcm_response_data
        local encoded = {}
        if response.nonce ~= nil then encoded[#encoded + 1] = pb.bytes_field(1, response.nonce) end
        if response.counter and response.counter ~= 0 then encoded[#encoded + 1] = pb.varint_field(2, response.counter) end
        if response.tag ~= nil then encoded[#encoded + 1] = pb.bytes_field(3, response.tag) end
        out[#out + 1] = pb.bytes_field(9, table.concat(encoded))
    end
    return table.concat(out)
end

function M.encode_routable_message(value)
    local out = {}
    if value.to_destination then out[#out + 1] = pb.bytes_field(6, encode_destination(value.to_destination)) end
    if value.from_destination then out[#out + 1] = pb.bytes_field(7, encode_destination(value.from_destination)) end
    if value.signed_message_status then
        local status = value.signed_message_status
        local encoded = {}
        if status.operation_status and status.operation_status ~= 0 then
            encoded[#encoded + 1] = pb.varint_field(1, status.operation_status)
        end
        if status.signed_message_fault and status.signed_message_fault ~= 0 then
            encoded[#encoded + 1] = pb.varint_field(2, status.signed_message_fault)
        end
        if #encoded > 0 then out[#out + 1] = pb.bytes_field(12, table.concat(encoded)) end
    end
    if value.request_uuid ~= nil then out[#out + 1] = pb.bytes_field(50, value.request_uuid) end
    if value.uuid ~= nil then out[#out + 1] = pb.bytes_field(51, value.uuid) end
    if value.flags and value.flags ~= 0 then out[#out + 1] = pb.varint_field(52, value.flags) end
    if value.protobuf_message_as_bytes ~= nil then
        out[#out + 1] = pb.bytes_field(10, value.protobuf_message_as_bytes)
    end
    if value.session_info_request then
        local hello = value.session_info_request
        local encoded = {}
        if hello.public_key ~= nil then encoded[#encoded + 1] = pb.bytes_field(1, hello.public_key) end
        if hello.challenge ~= nil then encoded[#encoded + 1] = pb.bytes_field(2, hello.challenge) end
        out[#out + 1] = pb.bytes_field(14, table.concat(encoded))
    end
    if value.session_info ~= nil then out[#out + 1] = pb.bytes_field(15, value.session_info) end
    if value.signature_data then out[#out + 1] = pb.bytes_field(13, encode_signature(value.signature_data)) end
    return table.concat(out)
end

local session_info_spec = {
    [1] = {"counter", "uint32"}, [2] = {"public_key", "bytes"}, [3] = {"epoch", "bytes"},
    [4] = {"clock_time", "fixed32"}, [5] = {"status", "uint32"}, [6] = {"handle", "uint32"}, [7] = {"flags", "uint32"},
}

function M.decode_session_info(data)
    local value, decode_error = decode_message(data, session_info_spec)
    if not value then return nil, decode_error end
    value.counter = value.counter or 0
    value.clock_time = value.clock_time or 0
    value.status = value.status or 0
    value.handle = value.handle or 0
    value.flags = value.flags or 0
    return value
end

function M.encode_session_info(value)
    local out = {}
    if value.counter and value.counter ~= 0 then out[#out + 1] = pb.varint_field(1, value.counter) end
    if value.public_key ~= nil then out[#out + 1] = pb.bytes_field(2, value.public_key) end
    if value.epoch ~= nil then out[#out + 1] = pb.bytes_field(3, value.epoch) end
    if value.clock_time and value.clock_time ~= 0 then out[#out + 1] = pb.fixed32_field(4, value.clock_time) end
    if value.status and value.status ~= 0 then out[#out + 1] = pb.varint_field(5, value.status) end
    if value.handle and value.handle ~= 0 then out[#out + 1] = pb.varint_field(6, value.handle) end
    if value.flags and value.flags ~= 0 then out[#out + 1] = pb.varint_field(7, value.flags) end
    return table.concat(out)
end

local function bytes_argument(value, name)
    assert(type(value) == "string", name .. " must be a string")
    return value
end
local function public_key_argument(value)
    bytes_argument(value, "public_key")
    assert(#value == 65 and value:byte(1) == 4, "public_key must be an uncompressed P-256 point")
    return value
end
local function u32be(value) return string.pack(">I4", integer(value, "uint32", 0, 0xffffffff)) end
local function tlv(tag, value)
    bytes_argument(value, "metadata value")
    assert(#value <= 255, "metadata value too long")
    return string.char(tag, #value) .. value
end

function M.request_metadata(value)
    local flags = value.flags or 0
    local out = {
        tlv(0, string.char(M.SIGNATURE_TYPE_AES_GCM_PERSONALIZED)),
        tlv(1, string.char(integer(value.domain, "domain", 0, 255))),
        tlv(2, bytes_argument(value.vin, "vin")),
        tlv(3, bytes_argument(value.epoch, "epoch")),
        tlv(4, u32be(value.expires_at)), tlv(5, u32be(value.counter)),
    }
    if flags ~= 0 then out[#out + 1] = tlv(7, u32be(flags)) end
    out[#out + 1] = "\255"
    return table.concat(out)
end

function M.response_metadata(value)
    local out = {
        tlv(0, string.char(M.SIGNATURE_TYPE_AES_GCM_RESPONSE)),
        tlv(1, string.char(integer(value.domain, "domain", 0, 255))),
        tlv(2, bytes_argument(value.vin, "vin")),
        tlv(5, u32be(value.counter)), tlv(7, u32be(value.flags or 0)),
        tlv(8, bytes_argument(value.request_hash, "request_hash")),
        tlv(9, u32be(value.fault or 0)), "\255",
    }
    return table.concat(out)
end

function M.session_info_metadata(vin, challenge)
    return tlv(0, string.char(M.SIGNATURE_TYPE_HMAC)) .. tlv(2, bytes_argument(vin, "vin"))
        .. tlv(6, bytes_argument(challenge, "challenge")) .. "\255"
end

function M.request_hash(tag)
    bytes_argument(tag, "tag")
    assert(#tag == 16, "AES-GCM tag must be 16 bytes")
    return string.char(M.SIGNATURE_TYPE_AES_GCM_PERSONALIZED) .. tag
end

function M.encode_session_info_request(value)
    public_key_argument(value.public_key)
    assert(#bytes_argument(value.routing_address, "routing_address") == 16, "routing_address must be 16 bytes")
    assert(#bytes_argument(value.uuid, "uuid") == 16, "handshake uuid must be 16 bytes")
    return M.encode_routable_message({
        to_destination = {domain = integer(value.domain, "domain", 2, 3)},
        from_destination = {routing_address = value.routing_address},
        session_info_request = {public_key = value.public_key, challenge = value.challenge},
        uuid = value.uuid,
    })
end

local category_fields = {charge = 2, climate = 3, drive = 4}
local function normalize_categories(categories)
    local selected = {}
    if categories == nil then
        selected = {charge = true, climate = true, drive = true}
    elseif #categories > 0 then
        for _, name in ipairs(categories) do
            assert(category_fields[name], "unknown vehicle data category")
            selected[name] = true
        end
    else
        for name, enabled in pairs(categories) do
            assert(category_fields[name], "unknown vehicle data category")
            if enabled then selected[name] = true end
        end
    end
    assert(next(selected), "at least one vehicle data category is required")
    return selected
end

function M.encode_get_vehicle_data(categories)
    local selected = normalize_categories(categories)
    local get = {}
    for _, name in ipairs({"charge", "climate", "drive"}) do
        if selected[name] then get[#get + 1] = pb.bytes_field(category_fields[name], "") end
    end
    local vehicle_action = pb.bytes_field(1, table.concat(get))
    return pb.bytes_field(2, vehicle_action)
end

-- Authenticated AddKeyWithRole payload (UnsignedMessage), fixed to least-privilege monitoring.
function M.encode_add_key_payload(public_key, form_factor)
    public_key_argument(public_key)
    form_factor = form_factor or 0
    integer(form_factor, "form_factor", 0, 9)
    assert(form_factor == 0 or form_factor == 1 or form_factor == 6 or form_factor == 7 or form_factor == 9,
        "unsupported key form factor")
    local key = pb.bytes_field(1, public_key)
    local permission = pb.bytes_field(1, key) .. pb.varint_field(4, M.ROLE_VEHICLE_MONITOR)
    local metadata = form_factor ~= 0 and pb.varint_field(1, form_factor) or ""
    local whitelist = pb.bytes_field(6, metadata) .. pb.bytes_field(5, permission)
    return pb.bytes_field(16, whitelist)
end

-- Official SendAddKeyRequestWithRole: raw ToVCSECMessage over BLE, approved by NFC + vehicle UI.
function M.encode_add_key_request(public_key, form_factor)
    local payload = M.encode_add_key_payload(public_key, form_factor)
    local signed = pb.bytes_field(2, payload) .. pb.varint_field(3, 2) -- SIGNATURE_TYPE_PRESENT_KEY
    return pb.bytes_field(1, signed)
end

local shift_spec = {}
for number, name in ipairs({"Invalid", "P", "R", "N", "D", "SNA"}) do
    shift_spec[number] = {name, "bytes", oneof = "gear"}
end
local function decode_shift(data) return decode_message(data, shift_spec) end
local drive_spec = {
    [1] = {"shift_state", "message", decode = decode_shift},
    [102] = {"speed", "uint32", oneof = "optional_speed"},
    [103] = {"power", "int32", oneof = "optional_power"},
    [106] = {"speed_float", "float", oneof = "optional_speed_float"},
}
local charge_spec = {
    [111] = {"battery_range", "float", oneof = "optional_battery_range"},
    [112] = {"est_battery_range", "float", oneof = "optional_est_battery_range"},
    [113] = {"ideal_battery_range", "float", oneof = "optional_ideal_battery_range"},
    [114] = {"battery_level", "int32", oneof = "optional_battery_level"},
    [115] = {"usable_battery_level", "int32", oneof = "optional_usable_battery_level"},
}
local climate_spec = {
    [101] = {"inside_temp_celsius", "float", oneof = "optional_inside_temp"},
    [102] = {"outside_temp_celsius", "float", oneof = "optional_outside_temp"},
}

local function decode_drive(data) return decode_message(data, drive_spec) end
local function decode_charge(data) return decode_message(data, charge_spec) end
local function decode_climate(data) return decode_message(data, climate_spec) end
local vehicle_data_spec = {
    [3] = {"charge_state", "message", decode = decode_charge},
    [4] = {"climate_state", "message", decode = decode_climate},
    [5] = {"drive_state", "message", decode = decode_drive},
}

function M.parse_vehicle_data(data)
    local decoded, decode_error = decode_message(data, vehicle_data_spec)
    if not decoded then return nil, decode_error end
    local output = {categories = {
        drive = decoded.drive_state ~= nil,
        charge = decoded.charge_state ~= nil,
        climate = decoded.climate_state ~= nil,
    }}
    if decoded.drive_state then
        local drive = decoded.drive_state
        output.gear = next(drive.shift_state or {})
        local speed = drive.speed_float ~= nil and drive.speed_float or drive.speed
        if speed ~= nil then output.speed_kmh = speed * M.MILES_TO_KM end
        output.power_kw = drive.power
    end
    if decoded.charge_state then
        local charge = decoded.charge_state
        for _, name in ipairs({"battery_range", "est_battery_range", "ideal_battery_range"}) do
            if charge[name] ~= nil then output[name .. "_km"] = charge[name] * M.MILES_TO_KM end
        end
        output.battery_level = charge.battery_level
        output.usable_battery_level = charge.usable_battery_level
    end
    if decoded.climate_state then
        output.inside_temp_celsius = decoded.climate_state.inside_temp_celsius
        output.outside_temp_celsius = decoded.climate_state.outside_temp_celsius
    end
    return output
end

local reason_spec = {[1] = {"plain_text", "bytes", oneof = "reason"}}
local action_status_spec = {
    [1] = {"result", "uint32"},
    [2] = {"result_reason", "message", decode = function(data) return decode_message(data, reason_spec) end},
}
local car_response_spec = {
    [1] = {"action_status", "message", decode = function(data) return decode_message(data, action_status_spec) end},
    [2] = {"vehicle_data", "bytes", oneof = "response_msg"},
}

function M.parse_car_server_response(data)
    local response, decode_error = decode_message(data, car_response_spec)
    if not response then return nil, decode_error end
    local status = response.action_status or {result = 0}
    status.result = status.result or 0
    if status.result ~= 0 then
        local reason = status.result_reason and status.result_reason.plain_text or "unspecified error"
        return nil, {code = "action_error", message = reason, reason = reason}
    end
    local vehicle_data
    if response.vehicle_data ~= nil then
        vehicle_data, decode_error = M.parse_vehicle_data(response.vehicle_data)
        if not vehicle_data then return nil, decode_error end
    end
    return {action_status = status, vehicle_data = vehicle_data}
end

local function protocol_error(code, message, extra)
    local value = {code = code, message = message or code}
    if extra then for key, item in pairs(extra) do value[key] = item end end
    return value
end

local function constant_time_equal(left, right)
    if type(left) ~= "string" or type(right) ~= "string" or #left ~= #right then return false end
    local difference = 0
    for i = 1, #left do difference = difference | (left:byte(i) ~ right:byte(i)) end
    return difference == 0
end
M.constant_time_equal = constant_time_equal

local Session = {}
Session.__index = Session
M.Session = Session

-- crypto interface (dot-call functions):
-- derive_key(vehicle_public_key) -> 16-byte ECDH/SHA1 session key
-- sha256(data) -> 32 bytes; hmac_sha256(key, data) -> 32 bytes
-- aes_gcm_encrypt(key, nonce, plaintext, aad) -> ciphertext, 16-byte tag
-- aes_gcm_decrypt(key, nonce, ciphertext, aad, tag) -> plaintext or nil, error
-- random_bytes(length) is optional when callers provide every UUID and nonce.
function M.new_session(configuration)
    assert(type(configuration) == "table", "configuration required")
    assert(configuration.domain == M.DOMAIN_VCSEC or configuration.domain == M.DOMAIN_INFOTAINMENT,
        "domain must be VCSEC or Infotainment")
    public_key_argument(configuration.public_key)
    assert(#bytes_argument(configuration.routing_address, "routing_address") == 16, "routing_address must be 16 bytes")
    bytes_argument(configuration.vin, "vin")
    assert(#configuration.vin <= 255, "vin too long")
    local crypto = configuration.crypto
    assert(type(crypto) == "table", "crypto interface required")
    for _, name in ipairs({"derive_key", "sha256", "hmac_sha256", "aes_gcm_encrypt", "aes_gcm_decrypt"}) do
        assert(type(crypto[name]) == "function", "crypto." .. name .. " required")
    end
    return setmetatable({
        domain = configuration.domain, vin = configuration.vin, public_key = configuration.public_key,
        routing_address = configuration.routing_address, crypto = crypto,
        random_bytes = configuration.random_bytes or crypto.random_bytes,
        max_latency = configuration.max_latency or 4, default_ttl = configuration.default_ttl or 5,
        ready = false, needs_resync = true,
    }, Session)
end

function Session:_random(length)
    assert(type(self.random_bytes) == "function", "random_bytes required when uuid/nonce is not supplied")
    local value, err = self.random_bytes(length)
    assert(type(value) == "string" and #value == length, err or "random_bytes returned wrong length")
    return value
end

function Session:_sha256(data)
    local digest = self.crypto.sha256(data)
    if type(digest) ~= "string" or #digest ~= 32 then return nil, protocol_error("crypto_error", "invalid SHA-256 result") end
    return digest
end

function Session:_hmac(key, data)
    local digest = self.crypto.hmac_sha256(key, data)
    if type(digest) ~= "string" or #digest ~= 32 then return nil, protocol_error("crypto_error", "invalid HMAC result") end
    return digest
end

function Session:_fail(code, message, resync, extra)
    self.last_error = code
    if resync then self.ready, self.needs_resync = false, true end
    local details = {resync = resync or false}
    if extra then for key, value in pairs(extra) do details[key] = value end end
    return nil, protocol_error(code, message, details)
end

function Session:start_handshake(now)
    assert(type(now) == "number", "now required")
    local uuid = self:_random(16)
    local pending = {kind = "handshake", uuid = uuid, sent_at = now}
    local encoded = M.encode_session_info_request({
        domain = self.domain, public_key = self.public_key,
        routing_address = self.routing_address, uuid = uuid,
    })
    self.pending = pending
    return encoded, pending
end

function Session:vehicle_time(now)
    if not self.epoch_start then return nil end
    return now - self.epoch_start
end

function Session:build_request(payload, now, options)
    options = options or {}
    bytes_argument(payload, "payload")
    assert(type(now) == "number", "now required")
    if self.pending then return self:_fail("request_busy", "a request is already pending", false) end
    if not self.ready or not self.key or self.needs_resync then
        return self:_fail("not_ready", "session handshake required", true)
    end
    local vehicle_now = self:vehicle_time(now)
    local ttl = options.ttl or self.default_ttl
    if not vehicle_now or vehicle_now < 0 or vehicle_now > 0x40000000 or type(ttl) ~= "number" or ttl <= 0 then
        return self:_fail("session_expired", "session clock expired or invalid", true)
    end
    local expires_at = math.floor(vehicle_now + ttl)
    if expires_at < 0 or expires_at > 0xffffffff or expires_at > 0x40000000 then
        return self:_fail("session_expired", "request expiration is outside the session epoch", true)
    end
    if self.counter >= 0xffffffff then
        return self:_fail("counter_rollover", "session counter exhausted", true)
    end
    local counter = self.counter + 1
    local uuid = options.uuid or self:_random(16)
    local nonce = options.nonce or self:_random(12)
    if #bytes_argument(uuid, "uuid") ~= 16 then return nil, protocol_error("invalid_uuid", "uuid must be 16 bytes") end
    if #bytes_argument(nonce, "nonce") ~= 12 then return nil, protocol_error("invalid_nonce", "nonce must be 12 bytes") end
    local flags = options.flags
    if flags == nil then flags = M.FLAG_ENCRYPT_RESPONSE end
    integer(flags, "flags", 0, 0xffffffff)
    local metadata = M.request_metadata({
        domain = self.domain, vin = self.vin, epoch = self.epoch,
        expires_at = expires_at, counter = counter, flags = flags,
    })
    local aad, crypto_error = self:_sha256(metadata)
    if not aad then return nil, crypto_error end
    self.counter = counter -- Official signer consumes the counter even if encryption fails.
    local ciphertext, tag = self.crypto.aes_gcm_encrypt(self.key, nonce, payload, aad)
    if type(ciphertext) ~= "string" or #ciphertext ~= #payload or type(tag) ~= "string" or #tag ~= 16 then
        return nil, protocol_error("crypto_error", "AES-GCM encryption failed")
    end
    local message = {
        to_destination = {domain = self.domain}, from_destination = {routing_address = self.routing_address},
        protobuf_message_as_bytes = ciphertext,
        signature_data = {
            signer_identity = {public_key = self.public_key},
            aes_gcm_personalized_data = {
                epoch = self.epoch, nonce = nonce, counter = counter, expires_at = expires_at, tag = tag,
            },
        },
        flags = flags, uuid = uuid,
    }
    local pending = {
        kind = "command", uuid = uuid, sent_at = now, request_hash = M.request_hash(tag),
        response_counters = {}, categories = options.categories,
    }
    self.pending = pending
    return M.encode_routable_message(message), pending
end

function Session:request_vehicle_data(categories, now, options)
    if self.domain ~= M.DOMAIN_INFOTAINMENT then
        return nil, protocol_error("invalid_domain", "GetVehicleData requires Infotainment")
    end
    local selected = normalize_categories(categories)
    local payload = M.encode_get_vehicle_data(selected)
    options = options or {}
    options.categories = selected
    return self:build_request(payload, now, options)
end

local function check_response_envelope(self, message, pending, handshake)
    if message.from_destination == nil or message.from_destination.domain ~= self.domain
        or message.to_destination == nil or message.to_destination.routing_address ~= self.routing_address then
        return false
    end
    local request_uuid = message.request_uuid
    if request_uuid ~= nil and #request_uuid ~= 0 and #request_uuid ~= 16 then return false end
    if handshake or self.domain ~= M.DOMAIN_VCSEC or (request_uuid ~= nil and #request_uuid ~= 0) then
        return request_uuid == pending.uuid
    end
    return true -- VCSEC may omit request_uuid; routing and encrypted request-hash still bind it.
end

local function accept_response_counter(pending, counter)
    if pending.response_counters[counter] then return false end
    local maximum = pending.response_max
    if maximum and counter < maximum and maximum - counter > 32 then return false end
    pending.response_counters[counter] = true
    if not maximum or counter > maximum then maximum = counter end
    pending.response_max = maximum
    for seen in pairs(pending.response_counters) do
        if seen < maximum - 32 then pending.response_counters[seen] = nil end
    end
    return true
end

function Session:decrypt_response(encoded, pending)
    pending = pending or self.pending
    if not pending or pending.kind ~= "command" then return nil, protocol_error("no_pending_request", "no command pending") end
    local message = encoded
    if type(encoded) == "string" then
        local decode_error
        message, decode_error = M.decode_routable_message(encoded)
        if not message then return nil, protocol_error("invalid_protobuf", decode_error) end
    end
    if not check_response_envelope(self, message, pending, false) then
        return nil, protocol_error("request_mismatch", "response does not match the pending request")
    end
    local payload = message.protobuf_message_as_bytes
    if payload == nil then
        if message.signed_message_status.signed_message_fault == 0 then
            return nil, protocol_error("missing_payload", "response payload missing")
        end
        -- Tesla can omit the protobuf field on a fault with an empty body.
        payload = ""
    end
    local response_data = message.signature_data and message.signature_data.aes_gcm_response_data
    local counter
    if response_data then
        if not self.key then return nil, protocol_error("not_ready", "no response decryption key") end
        if type(response_data.nonce) ~= "string" or #response_data.nonce ~= 12 then
            return nil, protocol_error("invalid_nonce", "response nonce must be 12 bytes", {fault = 16})
        end
        if type(response_data.tag) ~= "string" or #response_data.tag ~= 16 then
            return nil, protocol_error("invalid_tag", "response tag must be 16 bytes")
        end
        counter = response_data.counter
        local metadata = M.response_metadata({
            domain = self.domain, vin = self.vin, counter = counter, flags = message.flags,
            request_hash = pending.request_hash,
            fault = message.signed_message_status.signed_message_fault,
        })
        local aad, crypto_error = self:_sha256(metadata)
        if not aad then return nil, crypto_error end
        local plaintext = self.crypto.aes_gcm_decrypt(self.key, response_data.nonce, payload, aad, response_data.tag)
        if type(plaintext) ~= "string" then
            self.last_error = "authentication_tag"
            return nil, protocol_error("authentication_tag", "response authentication/decryption failed", {resync = false})
        end
        if not accept_response_counter(pending, counter) then
            return nil, protocol_error("replayed_response", "response counter was already used or is too old", {counter = counter})
        end
        payload = plaintext
    end
    return {
        protobuf_message_as_bytes = payload, message = message, counter = counter,
        fault = message.signed_message_status.signed_message_fault,
        operation_status = message.signed_message_status.operation_status,
    }
end

local resync_faults = {[5] = true, [6] = true, [15] = true, [17] = true, [26] = true}

function Session:_accept_session_info(message, pending, now)
    if not check_response_envelope(self, message, pending, pending.kind == "handshake") then
        return nil, protocol_error("request_mismatch", "session info challenge does not match")
    end
    if type(now) ~= "number" or now < pending.sent_at or now - pending.sent_at > self.max_latency then
        return nil, protocol_error("stale_session_info", "session info arrived too late", {stale = true})
    end
    local raw_info = message.session_info
    local tag = message.signature_data and message.signature_data.session_info_tag
        and message.signature_data.session_info_tag.tag
    if type(raw_info) ~= "string" or type(tag) ~= "string" or #tag ~= 32 then
        return nil, protocol_error("missing_session_authentication", "session info or HMAC tag missing")
    end
    local info, decode_error = M.decode_session_info(raw_info)
    if not info then return nil, protocol_error("invalid_session_info", decode_error) end
    if type(info.public_key) ~= "string" or #info.public_key ~= 65 or info.public_key:byte(1) ~= 4
        or type(info.epoch) ~= "string" or #info.epoch ~= 16 then
        return nil, protocol_error("invalid_session_info", "invalid public key or epoch")
    end
    local key = self.key
    if not key then
        key = self.crypto.derive_key(info.public_key)
        if type(key) ~= "string" or #key ~= 16 then
            return nil, protocol_error("crypto_error", "ECDH key derivation failed")
        end
    end
    local subkey, crypto_error = self:_hmac(key, "session info")
    if not subkey then return nil, crypto_error end
    local expected
    expected, crypto_error = self:_hmac(subkey, M.session_info_metadata(self.vin, pending.uuid) .. raw_info)
    if not expected then return nil, crypto_error end
    if not constant_time_equal(expected, tag) then
        return nil, protocol_error("session_info_tag", "session info HMAC mismatch", {resync = false})
    end
    if self.vehicle_public_key and info.public_key ~= self.vehicle_public_key then
        return nil, protocol_error("vehicle_key_changed", "vehicle public key changed")
    end
    if self.epoch == info.epoch and self.set_time and info.clock_time < self.set_time then
        return nil, protocol_error("stale_session_info", "session clock moved backwards", {stale = true})
    end
    if info.clock_time > 0x40000000 then
        return self:_fail("session_expired", "vehicle epoch expired", true)
    end
    if info.status ~= 0 then
        return nil, protocol_error("key_not_paired", "public key is not on the vehicle whitelist", {status = info.status})
    end
    if self.epoch == info.epoch and self.counter then
        self.counter = math.max(self.counter, info.counter)
    else
        self.counter = info.counter
    end
    self.key = key
    self.vehicle_public_key = info.public_key
    self.epoch = info.epoch
    self.set_time = info.clock_time
    self.epoch_start = now - info.clock_time
    self.session_flags = info.flags
    self.session_handle = info.handle
    self.ready, self.needs_resync, self.last_error = true, false, nil
    return info
end

function Session:receive(encoded, now)
    if not self.pending then return nil, protocol_error("no_pending_request", "no request pending") end
    local pending = self.pending
    local message = encoded
    if type(encoded) == "string" then
        local decode_error
        message, decode_error = M.decode_routable_message(encoded)
        if not message then return nil, protocol_error("invalid_protobuf", decode_error) end
    end
    if message.session_info ~= nil then
        local info, session_error = self:_accept_session_info(message, pending, now)
        if not info then return nil, session_error end
        self.pending = nil
        local fault = message.signed_message_status.signed_message_fault
        if fault ~= 0 then
            return nil, protocol_error("vehicle_fault", "vehicle returned fault " .. fault, {
                fault = fault, resync = resync_faults[fault] or false, session_updated = true,
            })
        end
        return {session_info = info, resynchronized = pending.kind ~= "handshake"}
    end
    if pending.kind == "handshake" then
        if not check_response_envelope(self, message, pending, true) then
            return nil, protocol_error("request_mismatch", "handshake response does not match request")
        end
        local status = message.signed_message_status
        if status and status.signed_message_fault == 3 then -- UNKNOWN_KEY_ID
            return nil, protocol_error("key_not_paired", "vehicle did not recognize the public key",
                {fault = status.signed_message_fault, operation_status = status.operation_status})
        end
        if status and (status.signed_message_fault ~= 0 or status.operation_status == 2) then
            return nil, protocol_error("handshake_status",
                string.format("Tesla 握手拒绝 %d/%d", status.operation_status, status.signed_message_fault),
                {fault = status.signed_message_fault, operation_status = status.operation_status})
        end
        return nil, protocol_error("handshake_without_session_info", "handshake response contains no SessionInfo")
    end
    local result, response_error = self:decrypt_response(message, pending)
    if not result then return nil, response_error end
    local fault = result.fault
    if fault ~= 0 then
        self.pending = nil
        local resync = resync_faults[fault] or false
        if resync then self.ready, self.needs_resync = false, true end
        self.last_error = "vehicle_fault"
        return nil, protocol_error("vehicle_fault", "vehicle returned fault " .. fault, {
            fault = fault, resync = resync,
        })
    end
    if self.domain == M.DOMAIN_INFOTAINMENT then
        self.pending = nil
        local parsed, parse_error = M.parse_car_server_response(result.protobuf_message_as_bytes)
        if not parsed then
            if type(parse_error) == "string" then
                return nil, protocol_error("invalid_vehicle_response", parse_error, {possible_success = true})
            end
            return nil, parse_error
        end
        result.vehicle_data = parsed.vehicle_data
        result.action_status = parsed.action_status
        result.categories = pending.categories
    end
    -- VCSEC can emit multiple responses; call close_request after its terminal response.
    return result
end

function Session:close_request()
    self.pending = nil
end

local Poller = {}
Poller.__index = Poller
M.Poller = Poller

local poll_fields = {
    drive = {"speed_kmh", "power_kw"},
    charge = {"battery_range_km", "est_battery_range_km", "ideal_battery_range_km", "battery_level", "usable_battery_level"},
    climate = {"inside_temp_celsius", "outside_temp_celsius"},
}

function M.new_poller()
    return setmetatable({
        values = {}, last_success = {}, last_failure = {}, drive_updated = {}, next_drive = 0, next_slow = 0,
    }, Poller)
end

function Poller:_expire(now)
    for name, updated in pairs(self.drive_updated) do
        if now < updated or now - updated > 6 then
            self.values[name], self.drive_updated[name] = nil, nil
        end
    end
    local groups = {charge = 15, climate = 15}
    for group, lifetime in pairs(groups) do
        local updated = self.last_success[group]
        if updated and (now < updated or now - updated > lifetime) then
            for _, name in ipairs(poll_fields[group]) do self.values[name] = nil end
            self.last_success[group] = nil
        end
    end
end

-- Atomically claims due polls. slow means charge + climate; no notification/subscription is implied.
function Poller:poll_due(now)
    assert(type(now) == "number", "now required")
    self:_expire(now)
    local due = {drive = false, slow = false}
    if now >= self.next_drive then
        due.drive = true
        self.next_drive = now + 0.2
    end
    if now >= self.next_slow then
        due.slow = true
        self.next_slow = now + 10
    end
    return due
end

function Poller:update(vehicle_data, now)
    assert(type(vehicle_data) == "table" and type(vehicle_data.categories) == "table", "parsed vehicle_data required")
    assert(type(now) == "number", "now required")
    for group, fields in pairs(poll_fields) do
        if vehicle_data.categories[group] then
            for _, name in ipairs(fields) do
                if group ~= "drive" or vehicle_data[name] ~= nil then
                    self.values[name] = vehicle_data[name]
                    if group == "drive" then self.drive_updated[name] = now end
                end
            end
            self.last_success[group] = now
            self.last_failure[group] = nil
        end
    end
end

function Poller:fail(group, now)
    assert(group == "drive" or group == "slow" or group == "charge" or group == "climate", "invalid poll group")
    assert(type(now) == "number", "now required")
    if group == "slow" then
        self.last_failure.charge, self.last_failure.climate = now, now
    else
        self.last_failure[group] = now
    end
    self:_expire(now)
end

function Poller:snapshot(now)
    assert(type(now) == "number", "now required")
    self:_expire(now)
    return self.values
end

return M

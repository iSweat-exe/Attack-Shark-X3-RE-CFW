// Stores shared settings, handle maps, and hook state across hook files.
'use strict';

const config = {
    vidFilter: null,
    pidFilter: null,
    includeDll: true,
    includeIoctl: true,
    maxBytes: 1024,
    emitEmptyReads: false
};

const INTERESTING_DLL_RE = /(hidapi|hiddriver|hook|hid\.dll|setupapi|winusb|usb)/i;

const KNOWN_IOCTLS = {
    0x000B0191: 'IOCTL_HID_SET_FEATURE',
    0x000B0192: 'IOCTL_HID_GET_FEATURE',
    0x000B0193: 'IOCTL_HID_GET_INPUT_REPORT',
    0x000B0195: 'IOCTL_HID_SET_OUTPUT_REPORT',
    0x000B0183: 'IOCTL_HID_GET_COLLECTION_INFORMATION',
    0x000B0187: 'IOCTL_HID_GET_COLLECTION_DESCRIPTOR',
    0x000B01A2: 'IOCTL_HID_GET_MANUFACTURER_STRING',
    0x000B01A6: 'IOCTL_HID_GET_PRODUCT_STRING',
    0x000B01AA: 'IOCTL_HID_GET_SERIALNUMBER_STRING',
    0x000B0000: 'IOCTL_HID_GET_DRIVER_CONFIG',
    0x000B000F: 'IOCTL_HID_GET_POLL_FREQUENCY_MSEC',
    0x000B0014: 'IOCTL_HID_SET_POLL_FREQUENCY_MSEC',
    0x000B0064: 'IOCTL_GET_NUM_DEVICE_INPUT_BUFFERS',
    0x000B0068: 'IOCTL_SET_NUM_DEVICE_INPUT_BUFFERS'
};

const hidHandles = new Map();
const hidapiHandles = new Map();
// Avoid attaching twice to the same address.
const hookedAddrs = new Set();
const hookedLabels = [];
const watchedDlls = new Set();

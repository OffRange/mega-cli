from enum import IntEnum


class NodeType(IntEnum):
    FILE = 0
    FOLDER = 1
    CLOUD_DRIVE_ROOT = 2
    VAULT = 3
    RUBBISH_BIN = 4

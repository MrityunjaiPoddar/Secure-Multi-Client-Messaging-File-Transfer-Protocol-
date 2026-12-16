from enum import Enum

class Command(Enum):

    REGISTER = "REGISTER"
    LOGIN = "LOGIN"
    LIST = "LIST"
    MSG = "MSG"
    BROADCAST = "BROADCAST"
    UPLOAD = "UPLOAD"
    DOWNLOAD = "DOWNLOAD"
    SEND = "SEND"

    REQUEST = "REQUEST"
    APPROVE = "APPROVE"
    DECLINE = "DECLINE"

    LOGOUT = "LOGOUT"

class Status(Enum):

    SUCCESS = "SUCCESS"
    ERROR = "ERROR"

RESPONSES = {

    # General
    "INVALID_REQUEST_FORMAT":
        (400, Status.ERROR, "INVALID_REQUEST_FORMAT"),

    "INVALID_COMMAND":
        (400, Status.ERROR, "INVALID_COMMAND"),

    # Authentication / session
    "USER_SESSION_ACTIVE":
        (409, Status.ERROR, "USER_SESSION_ACTIVE"),

    "USERNAME_ALREADY_EXISTS":
        (409, Status.ERROR, "USERNAME_ALREADY_EXISTS"),

    "INVALID_CREDENTIAL_FORMAT":
        (400, Status.ERROR, "INVALID_CREDENTIAL_FORMAT"),

    "USER_REGISTERED":
        (201, Status.SUCCESS, "USER_REGISTERED"),

    "LOGIN_SUCCESSFUL":
        (200, Status.SUCCESS, "LOGIN_SUCCESSFUL"),

    "USER_NOT_FOUND":
        (404, Status.ERROR, "USER_NOT_FOUND"),

    "INVALID_PASSWORD":
        (401, Status.ERROR, "INVALID_PASSWORD"),

    "USER_ALREADY_ONLINE":
        (409, Status.ERROR, "USER_ALREADY_ONLINE"),

    "NOT_LOGGED_IN":
        (403, Status.ERROR, "NOT_LOGGED_IN"),

    "LOGOUT_SUCCESSFUL":
        (200, Status.SUCCESS, "LOGOUT_SUCCESSFUL"),


    # User / messaging
    "ACTIVE_USERS":
        (200, Status.SUCCESS, "ACTIVE_USERS"),

    "MESSAGE_SENT":
        (200, Status.SUCCESS, "MESSAGE_SENT"),

    "BROADCAST_SENT":
        (200, Status.SUCCESS, "BROADCAST_SENT"),

    "USER_OFFLINE":
        (409, Status.ERROR, "USER_OFFLINE"),

    "MESSAGE_DELIVERY_FAILED":
        (500, Status.ERROR, "MESSAGE_DELIVERY_FAILED"),

    "INVALID_MESSAGE":
        (400, Status.ERROR, "INVALID_MESSAGE"),

    "BROADCAST_DELIVERY_FAILED":
        (500, Status.ERROR, "BROADCAST_DELIVERY_FAILED"),

    # File transfer
    "READY_TO_RECEIVE":
        (100, Status.SUCCESS, "READY_TO_RECEIVE"),

    "FILE_UPLOADED":
        (201, Status.SUCCESS, "FILE_UPLOADED"),

    "FILE_FOUND":
        (200, Status.SUCCESS, "FILE_FOUND"),

    "DOWNLOAD_COMPLETE":
        (200, Status.SUCCESS, "DOWNLOAD_COMPLETE"),

    "FILE_SENT":
        (200, Status.SUCCESS, "FILE_SENT"),

    "FILE_NOT_FOUND":
        (404, Status.ERROR, "FILE_NOT_FOUND"),

    "FILE_ACCESS_DENIED":
        (403, Status.ERROR, "FILE_ACCESS_DENIED"),

    "INVALID_FILENAME":
        (400, Status.ERROR, "INVALID_FILENAME"),

    "INVALID_FILESIZE":
        (400, Status.ERROR, "INVALID_FILESIZE"),

    "FILE_STORAGE_FAILED":
        (500, Status.ERROR, "FILE_STORAGE_FAILED"),

    "FILE_TRANSFER_FAILED":
        (500, Status.ERROR, "FILE_TRANSFER_FAILED"),

    # File request workflow
    "REQUEST_SENT":
        (200, Status.SUCCESS, "REQUEST_SENT"),

    "REQUEST_DECLINED":
        (403, Status.ERROR, "REQUEST_DECLINED"),

    "FILE_NOT_FOUND_ON_SERVER":
        (404, Status.ERROR, "FILE_NOT_FOUND_ON_SERVER"),

    # User database
    "USER_DATABASE_ERROR":
        (500, Status.ERROR, "USER_DATABASE_ERROR"),

    "INTEGRITY_CHECK_FAILED":
        (422, Status.ERROR, "INTEGRITY_CHECK_FAILED"),


    # End-to-end encryption / public-key exchange

    "PUBLIC_KEY_REGISTERED":
        (200, Status.SUCCESS, "PUBLIC_KEY_REGISTERED"),

    "PUBLIC_KEY_FOUND":
        (200, Status.SUCCESS, "PUBLIC_KEY_FOUND"),

    "PUBLIC_KEY_NOT_FOUND":
        (404, Status.ERROR, "PUBLIC_KEY_NOT_FOUND"),

    "PUBLIC_KEY_INVALID":
        (400, Status.ERROR, "PUBLIC_KEY_INVALID"),
    }

# SERVER-INITIATED MESSAGE TYPES
class Event(Enum):

    MESSAGE = "MESSAGE"
    BROADCAST_MESSAGE = "BROADCAST_MESSAGE"
    FILE = "FILE"

    FILE_REQUEST = "FILE_REQUEST"
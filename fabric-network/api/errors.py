class BindingError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


class FabricOperationError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


class FabricCARegisterError(FabricOperationError):
    def __init__(self, message: str):
        super().__init__("FABRIC_CA_REGISTER_FAILED", message)


class FabricCAEnrollError(FabricOperationError):
    def __init__(self, message: str):
        super().__init__("FABRIC_CA_ENROLL_FAILED", message)


class WalletSaveError(FabricOperationError):
    def __init__(self, message: str):
        super().__init__("WALLET_SAVE_FAILED", message)


class FabricBindError(FabricOperationError):
    def __init__(self, message: str):
        super().__init__("FABRIC_BIND_FAILED", message)


class FabricPassportError(FabricOperationError):
    def __init__(self, message: str):
        super().__init__("FABRIC_PASSPORT_FAILED", message)


class FabricDataAccessError(FabricOperationError):
    def __init__(self, message: str):
        super().__init__("FABRIC_DATA_ACCESS_FAILED", message)


class DataUploadError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


class PassportError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


class DataAccessError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code

class FabricDataQueryError(FabricOperationError):
    def __init__(self, message: str):
        super().__init__("FABRIC_DATA_QUERY_FAILED", message)


class DataQueryError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code

class IdentityStatusError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


class IdentityAttributeError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


class FabricIdentityStatusError(FabricOperationError):
    def __init__(self, message: str):
        super().__init__("FABRIC_IDENTITY_STATUS_FAILED", message)


class FabricIdentityAttributeError(FabricOperationError):
    def __init__(self, message: str):
        super().__init__("FABRIC_IDENTITY_ATTRIBUTES_FAILED", message)


class FabricDataUploadError(FabricOperationError):
    def __init__(self, message: str):
        super().__init__("FABRIC_DATA_UPLOAD_FAILED", message)

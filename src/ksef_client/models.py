from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum as _Enum
from typing import Any

from . import openapi_models as _openapi_models

_OPENAPI_EXPORT_EXCLUDES = {
    "annotations",
    "Any",
    "Optional",
    "TypeAlias",
    "TypeVar",
    "cast",
    "dataclass",
    "field",
    "fields",
    "Enum",
    "get_args",
    "get_origin",
    "get_type_hints",
    "sys",
    "JsonValue",
    "OpenApiEnum",
    "OpenApiModel",
    "T",
}
_OPENAPI_EXPORTS = tuple(
    name
    for name in vars(_openapi_models)
    if not name.startswith("_") and name not in _OPENAPI_EXPORT_EXCLUDES
)

for _name in _OPENAPI_EXPORTS:
    if not _name.startswith("_"):
        globals()[_name] = getattr(_openapi_models, _name)

AuthenticationMethod = _openapi_models.AuthenticationMethod
AuthenticationMethodInfo = _openapi_models.AuthenticationMethodInfo
FormCode = _openapi_models.FormCode
InvoiceMetadataAuthorizedSubject = _openapi_models.InvoiceMetadataAuthorizedSubject
InvoiceMetadataBuyer = _openapi_models.InvoiceMetadataBuyer
InvoiceMetadataSeller = _openapi_models.InvoiceMetadataSeller
InvoiceMetadataThirdSubject = _openapi_models.InvoiceMetadataThirdSubject
InvoiceType = _openapi_models.InvoiceType
InvoicingMode = _openapi_models.InvoicingMode
PublicKeyCertificateUsage = _openapi_models.PublicKeyCertificateUsage


def _serialize_model_value(value: Any, *, omit_none: bool) -> Any:
    if isinstance(value, _Enum):
        return value.value
    if isinstance(value, list):
        return [_serialize_model_value(item, omit_none=omit_none) for item in value]
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        return to_dict(omit_none=omit_none)
    return value


def _parse_optional_model(value: Any, model_type: type[Any]) -> Any | None:
    if not isinstance(value, dict):
        return None
    return model_type.from_dict(value)


def _parse_optional_model_list(value: Any, model_type: type[Any]) -> list[Any] | None:
    if not isinstance(value, list):
        return None
    return [model_type.from_dict(item) for item in value if isinstance(item, dict)]


def _parse_optional_enum(value: Any, enum_type: type[_Enum]) -> Any | None:
    if value is None:
        return None
    return enum_type(value)


@dataclass(frozen=True)
class FileMetadata:
    file_size: int
    sha256_base64: str


@dataclass(frozen=True)
class InvoiceContent:
    content: str = field(repr=False)
    sha256_base64: str | None = None
    acquisition_date: str | None = None
    permanent_storage_date: str | None = None


@dataclass(frozen=True)
class BinaryContent:
    content: bytes = field(repr=False)
    sha256_base64: str | None = None
    acquisition_date: str | None = None
    permanent_storage_date: str | None = None


@dataclass(frozen=True)
class StatusInfo:
    code: int
    description: str
    details: list[str] | None = None
    extensions: dict[str, Any] | None = None

    @staticmethod
    def from_dict(data: dict[str, Any]) -> StatusInfo:
        raw_extensions = data.get("extensions")
        return StatusInfo(
            code=int(data.get("code", 0)),
            description=str(data.get("description", "")),
            details=data.get("details"),
            extensions=raw_extensions if isinstance(raw_extensions, dict) else None,
        )

    def to_dict(self, omit_none: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "code": self.code,
            "description": self.description,
        }
        if not omit_none or self.details is not None:
            payload["details"] = self.details
        if not omit_none or self.extensions is not None:
            payload["extensions"] = self.extensions
        return payload


@dataclass(frozen=True)
class TokenInfo:
    #: Token dostępowy/odświeżający — poza `repr()`, bo modele trafiają do logów
    #: i komunikatów błędów. Serializacja (`to_dict`) obejmuje pole bez zmian.
    token: str = field(repr=False)
    valid_until: str | None

    @staticmethod
    def from_dict(data: dict[str, Any]) -> TokenInfo:
        return TokenInfo(
            token=str(data.get("token", "")),
            valid_until=data.get("validUntil"),
        )

    def to_dict(self, omit_none: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {"token": self.token}
        if not omit_none or self.valid_until is not None:
            payload["validUntil"] = self.valid_until
        return payload


@dataclass(frozen=True)
class AuthenticationChallengeResponse:
    challenge: str
    timestamp: str
    timestamp_ms: int
    client_ip: str | None = None

    @staticmethod
    def from_dict(data: dict[str, Any]) -> AuthenticationChallengeResponse:
        raw_client_ip = data.get("clientIp")
        return AuthenticationChallengeResponse(
            challenge=str(data.get("challenge", "")),
            timestamp=str(data.get("timestamp", "")),
            timestamp_ms=int(data.get("timestampMs", 0)),
            client_ip=str(raw_client_ip) if raw_client_ip is not None else None,
        )

    def to_dict(self, omit_none: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "challenge": self.challenge,
            "timestamp": self.timestamp,
            "timestampMs": self.timestamp_ms,
        }
        if not omit_none or self.client_ip is not None:
            payload["clientIp"] = self.client_ip
        return payload


@dataclass(frozen=True)
class AuthenticationInitResponse:
    reference_number: str
    authentication_token: TokenInfo

    @staticmethod
    def from_dict(data: dict[str, Any]) -> AuthenticationInitResponse:
        return AuthenticationInitResponse(
            reference_number=str(data.get("referenceNumber", "")),
            authentication_token=TokenInfo.from_dict(data.get("authenticationToken", {})),
        )

    def to_dict(self, omit_none: bool = True) -> dict[str, Any]:
        return {
            "referenceNumber": self.reference_number,
            "authenticationToken": self.authentication_token.to_dict(omit_none=omit_none),
        }


@dataclass(frozen=True)
class AuthenticationOperationStatusResponse:
    status: StatusInfo
    authentication_method: AuthenticationMethod | None = None
    authentication_method_info: AuthenticationMethodInfo | None = None
    start_date: str | None = None
    is_token_redeemed: bool | None = None
    last_token_refresh_date: str | None = None
    refresh_token_valid_until: str | None = None

    @staticmethod
    def from_dict(data: dict[str, Any]) -> AuthenticationOperationStatusResponse:
        raw_method = data.get("authenticationMethod")
        raw_method_info = data.get("authenticationMethodInfo")
        return AuthenticationOperationStatusResponse(
            status=StatusInfo.from_dict(data.get("status", {})),
            authentication_method=(
                AuthenticationMethod(raw_method) if raw_method is not None else None
            ),
            authentication_method_info=(
                AuthenticationMethodInfo.from_dict(raw_method_info)
                if isinstance(raw_method_info, dict)
                else None
            ),
            start_date=str(data["startDate"]) if data.get("startDate") is not None else None,
            is_token_redeemed=(
                bool(data["isTokenRedeemed"])
                if data.get("isTokenRedeemed") is not None
                else None
            ),
            last_token_refresh_date=(
                str(data["lastTokenRefreshDate"])
                if data.get("lastTokenRefreshDate") is not None
                else None
            ),
            refresh_token_valid_until=(
                str(data["refreshTokenValidUntil"])
                if data.get("refreshTokenValidUntil") is not None
                else None
            ),
        )

    def to_dict(self, omit_none: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "status": self.status.to_dict(omit_none=omit_none),
        }
        if not omit_none or self.authentication_method is not None:
            payload["authenticationMethod"] = (
                self.authentication_method.value
                if self.authentication_method is not None
                else None
            )
        if not omit_none or self.authentication_method_info is not None:
            payload["authenticationMethodInfo"] = (
                self.authentication_method_info.to_dict(omit_none=omit_none)
                if self.authentication_method_info is not None
                else None
            )
        if not omit_none or self.start_date is not None:
            payload["startDate"] = self.start_date
        if not omit_none or self.is_token_redeemed is not None:
            payload["isTokenRedeemed"] = self.is_token_redeemed
        if not omit_none or self.last_token_refresh_date is not None:
            payload["lastTokenRefreshDate"] = self.last_token_refresh_date
        if not omit_none or self.refresh_token_valid_until is not None:
            payload["refreshTokenValidUntil"] = self.refresh_token_valid_until
        return payload


@dataclass(frozen=True)
class AuthenticationTokensResponse:
    #: Tokeny sesji — poza `repr()`, żeby nie wyciekały do logów i wyjątków.
    access_token: TokenInfo = field(repr=False)
    refresh_token: TokenInfo = field(repr=False)

    @staticmethod
    def from_dict(data: dict[str, Any]) -> AuthenticationTokensResponse:
        return AuthenticationTokensResponse(
            access_token=TokenInfo.from_dict(data.get("accessToken", {})),
            refresh_token=TokenInfo.from_dict(data.get("refreshToken", {})),
        )

    def to_dict(self, omit_none: bool = True) -> dict[str, Any]:
        return {
            "accessToken": self.access_token.to_dict(omit_none=omit_none),
            "refreshToken": self.refresh_token.to_dict(omit_none=omit_none),
        }


@dataclass(frozen=True)
class AuthenticationTokenRefreshResponse:
    #: Odświeżony token dostępu — poza `repr()` (patrz `TokenInfo.token`).
    access_token: TokenInfo = field(repr=False)

    @staticmethod
    def from_dict(data: dict[str, Any]) -> AuthenticationTokenRefreshResponse:
        return AuthenticationTokenRefreshResponse(
            access_token=TokenInfo.from_dict(data.get("accessToken", {})),
        )

    def to_dict(self, omit_none: bool = True) -> dict[str, Any]:
        return {"accessToken": self.access_token.to_dict(omit_none=omit_none)}


class LighthouseKsefStatus(str, _Enum):
    AVAILABLE = "AVAILABLE"
    MAINTENANCE = "MAINTENANCE"
    FAILURE = "FAILURE"
    TOTAL_FAILURE = "TOTAL_FAILURE"
    #: Status nierozpoznany albo nieobecny w odpowiedzi. Wartość istnieje po to,
    #: by brak danych nie był raportowany jako `AVAILABLE` (fail-open): CLI
    #: pokazuje wtedy „UNKNOWN”, a nie fałszywe „wszystko działa”.
    UNKNOWN = "UNKNOWN"


class LighthouseMessageCategory(str, _Enum):
    FAILURE = "FAILURE"
    TOTAL_FAILURE = "TOTAL_FAILURE"
    MAINTENANCE = "MAINTENANCE"


class LighthouseMessageType(str, _Enum):
    FAILURE_START = "FAILURE_START"
    FAILURE_END = "FAILURE_END"
    MAINTENANCE_ANNOUNCEMENT = "MAINTENANCE_ANNOUNCEMENT"


def _parse_enum(value: Any, enum_type: type[_Enum], default: _Enum) -> _Enum:
    try:
        return enum_type(value)
    except Exception:
        return default


@dataclass(frozen=True)
class LighthouseMessage:
    id: str
    event_id: int
    category: LighthouseMessageCategory
    type: LighthouseMessageType
    title: str
    text: str
    start: str
    end: str | None
    version: int
    published: str

    @staticmethod
    def from_dict(data: dict[str, Any]) -> LighthouseMessage:
        return LighthouseMessage(
            id=str(data.get("id", "")),
            event_id=int(data.get("eventId", 0)),
            category=LighthouseMessageCategory(
                _parse_enum(
                    data.get("category"),
                    LighthouseMessageCategory,
                    LighthouseMessageCategory.FAILURE,
                )
            ),
            type=LighthouseMessageType(
                _parse_enum(
                    data.get("type"),
                    LighthouseMessageType,
                    LighthouseMessageType.FAILURE_START,
                )
            ),
            title=str(data.get("title", "")),
            text=str(data.get("text", "")),
            start=str(data.get("start", "")),
            end=str(data["end"]) if data.get("end") is not None else None,
            version=int(data.get("version", 0)),
            published=str(data.get("published", "")),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "eventId": self.event_id,
            "category": self.category.value,
            "type": self.type.value,
            "title": self.title,
            "text": self.text,
            "start": self.start,
            "end": self.end,
            "version": self.version,
            "published": self.published,
        }


@dataclass(frozen=True)
class LighthouseStatusResponse:
    status: LighthouseKsefStatus
    messages: list[LighthouseMessage] | None = None

    @staticmethod
    def from_dict(data: dict[str, Any]) -> LighthouseStatusResponse:
        raw_messages = data.get("messages")
        messages = (
            [LighthouseMessage.from_dict(item) for item in raw_messages]
            if isinstance(raw_messages, list)
            else None
        )
        return LighthouseStatusResponse(
            status=LighthouseKsefStatus(
                _parse_enum(
                    data.get("status"),
                    LighthouseKsefStatus,
                    LighthouseKsefStatus.UNKNOWN,
                )
            ),
            messages=messages,
        )

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"status": self.status.value}
        if self.messages is not None:
            payload["messages"] = [message.to_dict() for message in self.messages]
        return payload


@dataclass(frozen=True)
class PublicKeyCertificate:
    certificate: str
    usage: list[PublicKeyCertificateUsage] = field(default_factory=list)
    certificate_id: str | None = None
    public_key_id: str | None = None
    valid_from: str | None = None
    valid_to: str | None = None

    @staticmethod
    def from_dict(data: dict[str, Any]) -> PublicKeyCertificate:
        raw_usage = data.get("usage")
        usage_values = raw_usage if isinstance(raw_usage, list) else []
        return PublicKeyCertificate(
            certificate=str(data.get("certificate", "")),
            usage=[PublicKeyCertificateUsage(str(item)) for item in usage_values],
            certificate_id=(
                str(data["certificateId"]) if data.get("certificateId") is not None else None
            ),
            public_key_id=str(data["publicKeyId"]) if data.get("publicKeyId") is not None else None,
            valid_from=str(data["validFrom"]) if data.get("validFrom") is not None else None,
            valid_to=str(data["validTo"]) if data.get("validTo") is not None else None,
        )

    def to_dict(self, omit_none: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "certificate": self.certificate,
            "usage": [item.value for item in self.usage],
        }
        if not omit_none or self.certificate_id is not None:
            payload["certificateId"] = self.certificate_id
        if not omit_none or self.public_key_id is not None:
            payload["publicKeyId"] = self.public_key_id
        if not omit_none or self.valid_from is not None:
            payload["validFrom"] = self.valid_from
        if not omit_none or self.valid_to is not None:
            payload["validTo"] = self.valid_to
        return payload


@dataclass(frozen=True)
class OpenOnlineSessionResponse:
    reference_number: str
    valid_until: str | None = None

    @staticmethod
    def from_dict(data: dict[str, Any]) -> OpenOnlineSessionResponse:
        return OpenOnlineSessionResponse(
            reference_number=str(data.get("referenceNumber", "")),
            valid_until=str(data["validUntil"]) if data.get("validUntil") is not None else None,
        )

    def to_dict(self, omit_none: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {"referenceNumber": self.reference_number}
        if not omit_none or self.valid_until is not None:
            payload["validUntil"] = self.valid_until
        return payload


@dataclass(frozen=True)
class InvoiceMetadata:
    acquisition_date: str | None = None
    buyer: InvoiceMetadataBuyer | None = None
    currency: str | None = None
    form_code: FormCode | None = None
    gross_amount: float | None = None
    has_attachment: bool | None = None
    invoice_hash: str | None = None
    invoice_number: str | None = None
    invoice_type: InvoiceType | None = None
    invoicing_date: str | None = None
    invoicing_mode: InvoicingMode | None = None
    is_self_invoicing: bool | None = None
    issue_date: str | None = None
    ksef_number: str | None = None
    net_amount: float | None = None
    permanent_storage_date: str | None = None
    seller: InvoiceMetadataSeller | None = None
    vat_amount: float | None = None
    authorized_subject: InvoiceMetadataAuthorizedSubject | None = None
    hash_of_corrected_invoice: str | None = None
    third_subjects: list[InvoiceMetadataThirdSubject] | None = None

    @staticmethod
    def from_dict(data: dict[str, Any]) -> InvoiceMetadata:
        return InvoiceMetadata(
            acquisition_date=(
                str(data["acquisitionDate"]) if data.get("acquisitionDate") is not None else None
            ),
            buyer=_parse_optional_model(data.get("buyer"), InvoiceMetadataBuyer),
            currency=str(data["currency"]) if data.get("currency") is not None else None,
            form_code=_parse_optional_model(data.get("formCode"), FormCode),
            gross_amount=(
                float(data["grossAmount"]) if data.get("grossAmount") is not None else None
            ),
            has_attachment=(
                bool(data["hasAttachment"]) if data.get("hasAttachment") is not None else None
            ),
            invoice_hash=(
                str(data["invoiceHash"]) if data.get("invoiceHash") is not None else None
            ),
            invoice_number=(
                str(data["invoiceNumber"]) if data.get("invoiceNumber") is not None else None
            ),
            invoice_type=_parse_optional_enum(data.get("invoiceType"), InvoiceType),
            invoicing_date=(
                str(data["invoicingDate"]) if data.get("invoicingDate") is not None else None
            ),
            invoicing_mode=_parse_optional_enum(data.get("invoicingMode"), InvoicingMode),
            is_self_invoicing=(
                bool(data["isSelfInvoicing"])
                if data.get("isSelfInvoicing") is not None
                else None
            ),
            issue_date=str(data["issueDate"]) if data.get("issueDate") is not None else None,
            ksef_number=str(data["ksefNumber"]) if data.get("ksefNumber") is not None else None,
            net_amount=float(data["netAmount"]) if data.get("netAmount") is not None else None,
            permanent_storage_date=(
                str(data["permanentStorageDate"])
                if data.get("permanentStorageDate") is not None
                else None
            ),
            seller=_parse_optional_model(data.get("seller"), InvoiceMetadataSeller),
            vat_amount=float(data["vatAmount"]) if data.get("vatAmount") is not None else None,
            authorized_subject=_parse_optional_model(
                data.get("authorizedSubject"),
                InvoiceMetadataAuthorizedSubject,
            ),
            hash_of_corrected_invoice=(
                str(data["hashOfCorrectedInvoice"])
                if data.get("hashOfCorrectedInvoice") is not None
                else None
            ),
            third_subjects=_parse_optional_model_list(
                data.get("thirdSubjects"),
                InvoiceMetadataThirdSubject,
            ),
        )

    def to_dict(self, omit_none: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        if not omit_none or self.acquisition_date is not None:
            payload["acquisitionDate"] = self.acquisition_date
        if not omit_none or self.buyer is not None:
            payload["buyer"] = _serialize_model_value(self.buyer, omit_none=omit_none)
        if not omit_none or self.currency is not None:
            payload["currency"] = self.currency
        if not omit_none or self.form_code is not None:
            payload["formCode"] = _serialize_model_value(self.form_code, omit_none=omit_none)
        if not omit_none or self.gross_amount is not None:
            payload["grossAmount"] = self.gross_amount
        if not omit_none or self.has_attachment is not None:
            payload["hasAttachment"] = self.has_attachment
        if not omit_none or self.invoice_hash is not None:
            payload["invoiceHash"] = self.invoice_hash
        if not omit_none or self.invoice_number is not None:
            payload["invoiceNumber"] = self.invoice_number
        if not omit_none or self.invoice_type is not None:
            payload["invoiceType"] = _serialize_model_value(self.invoice_type, omit_none=omit_none)
        if not omit_none or self.invoicing_date is not None:
            payload["invoicingDate"] = self.invoicing_date
        if not omit_none or self.invoicing_mode is not None:
            payload["invoicingMode"] = _serialize_model_value(
                self.invoicing_mode, omit_none=omit_none
            )
        if not omit_none or self.is_self_invoicing is not None:
            payload["isSelfInvoicing"] = self.is_self_invoicing
        if not omit_none or self.issue_date is not None:
            payload["issueDate"] = self.issue_date
        if not omit_none or self.ksef_number is not None:
            payload["ksefNumber"] = self.ksef_number
        if not omit_none or self.net_amount is not None:
            payload["netAmount"] = self.net_amount
        if not omit_none or self.permanent_storage_date is not None:
            payload["permanentStorageDate"] = self.permanent_storage_date
        if not omit_none or self.seller is not None:
            payload["seller"] = _serialize_model_value(self.seller, omit_none=omit_none)
        if not omit_none or self.vat_amount is not None:
            payload["vatAmount"] = self.vat_amount
        if not omit_none or self.authorized_subject is not None:
            payload["authorizedSubject"] = _serialize_model_value(
                self.authorized_subject,
                omit_none=omit_none,
            )
        if not omit_none or self.hash_of_corrected_invoice is not None:
            payload["hashOfCorrectedInvoice"] = self.hash_of_corrected_invoice
        if not omit_none or self.third_subjects is not None:
            payload["thirdSubjects"] = _serialize_model_value(
                self.third_subjects,
                omit_none=omit_none,
            )
        return payload


@dataclass(frozen=True)
class QueryInvoicesMetadataResponse:
    invoices: list[InvoiceMetadata] = field(default_factory=list)
    has_more: bool = False
    is_truncated: bool = False
    continuation_token: str | None = None
    last_permanent_storage_date: str | None = None
    permanent_storage_hwm_date: str | None = None

    @staticmethod
    def from_dict(data: dict[str, Any]) -> QueryInvoicesMetadataResponse:
        raw_invoices = data.get("invoices")
        if not isinstance(raw_invoices, list):
            invoice_list = data.get("invoiceList")
            raw_invoices = invoice_list if isinstance(invoice_list, list) else []
        invoices = [
            InvoiceMetadata.from_dict(item) for item in raw_invoices if isinstance(item, dict)
        ]
        return QueryInvoicesMetadataResponse(
            invoices=invoices,
            has_more=bool(data.get("hasMore", False)),
            is_truncated=bool(data.get("isTruncated", False)),
            continuation_token=(
                str(data["continuationToken"])
                if data.get("continuationToken") is not None
                else None
            ),
            last_permanent_storage_date=(
                str(data["lastPermanentStorageDate"])
                if data.get("lastPermanentStorageDate") is not None
                else None
            ),
            permanent_storage_hwm_date=(
                str(data["permanentStorageHwmDate"])
                if data.get("permanentStorageHwmDate") is not None
                else None
            ),
        )

    def to_dict(self, omit_none: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "invoices": [invoice.to_dict(omit_none=omit_none) for invoice in self.invoices],
            "hasMore": self.has_more,
            "isTruncated": self.is_truncated,
        }
        if not omit_none or self.continuation_token is not None:
            payload["continuationToken"] = self.continuation_token
        if not omit_none or self.last_permanent_storage_date is not None:
            payload["lastPermanentStorageDate"] = self.last_permanent_storage_date
        if not omit_none or self.permanent_storage_hwm_date is not None:
            payload["permanentStorageHwmDate"] = self.permanent_storage_hwm_date
        return payload


@dataclass(frozen=True)
class SessionInvoiceStatusResponse:
    status: StatusInfo
    invoice_hash: str | None = None
    invoicing_date: str | None = None
    ordinal_number: int | None = None
    reference_number: str | None = None
    acquisition_date: str | None = None
    invoice_file_name: str | None = None
    invoice_number: str | None = None
    invoicing_mode: InvoicingMode | None = None
    ksef_number: str | None = None
    permanent_storage_date: str | None = None
    upo_download_url: str | None = field(default=None, repr=False)
    upo_download_url_expiration_date: str | None = None

    @staticmethod
    def from_dict(data: dict[str, Any]) -> SessionInvoiceStatusResponse:
        raw_invoicing_mode = data.get("invoicingMode")
        return SessionInvoiceStatusResponse(
            status=StatusInfo.from_dict(data.get("status", {})),
            invoice_hash=str(data["invoiceHash"]) if data.get("invoiceHash") is not None else None,
            invoicing_date=(
                str(data["invoicingDate"]) if data.get("invoicingDate") is not None else None
            ),
            ordinal_number=(
                int(data["ordinalNumber"]) if data.get("ordinalNumber") is not None else None
            ),
            reference_number=(
                str(data["referenceNumber"]) if data.get("referenceNumber") is not None else None
            ),
            acquisition_date=(
                str(data["acquisitionDate"]) if data.get("acquisitionDate") is not None else None
            ),
            invoice_file_name=(
                str(data["invoiceFileName"]) if data.get("invoiceFileName") is not None else None
            ),
            invoice_number=(
                str(data["invoiceNumber"]) if data.get("invoiceNumber") is not None else None
            ),
            invoicing_mode=(
                InvoicingMode(raw_invoicing_mode) if raw_invoicing_mode is not None else None
            ),
            ksef_number=str(data["ksefNumber"]) if data.get("ksefNumber") is not None else None,
            permanent_storage_date=(
                str(data["permanentStorageDate"])
                if data.get("permanentStorageDate") is not None
                else None
            ),
            upo_download_url=(
                str(data["upoDownloadUrl"]) if data.get("upoDownloadUrl") is not None else None
            ),
            upo_download_url_expiration_date=(
                str(data["upoDownloadUrlExpirationDate"])
                if data.get("upoDownloadUrlExpirationDate") is not None
                else None
            ),
        )

    def to_dict(self, omit_none: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "status": self.status.to_dict(omit_none=omit_none),
        }
        if not omit_none or self.invoice_hash is not None:
            payload["invoiceHash"] = self.invoice_hash
        if not omit_none or self.invoicing_date is not None:
            payload["invoicingDate"] = self.invoicing_date
        if not omit_none or self.ordinal_number is not None:
            payload["ordinalNumber"] = self.ordinal_number
        if not omit_none or self.reference_number is not None:
            payload["referenceNumber"] = self.reference_number
        if not omit_none or self.acquisition_date is not None:
            payload["acquisitionDate"] = self.acquisition_date
        if not omit_none or self.invoice_file_name is not None:
            payload["invoiceFileName"] = self.invoice_file_name
        if not omit_none or self.invoice_number is not None:
            payload["invoiceNumber"] = self.invoice_number
        if not omit_none or self.invoicing_mode is not None:
            payload["invoicingMode"] = (
                self.invoicing_mode.value if self.invoicing_mode is not None else None
            )
        if not omit_none or self.ksef_number is not None:
            payload["ksefNumber"] = self.ksef_number
        if not omit_none or self.permanent_storage_date is not None:
            payload["permanentStorageDate"] = self.permanent_storage_date
        if not omit_none or self.upo_download_url is not None:
            payload["upoDownloadUrl"] = self.upo_download_url
        if not omit_none or self.upo_download_url_expiration_date is not None:
            payload["upoDownloadUrlExpirationDate"] = self.upo_download_url_expiration_date
        return payload


@dataclass(frozen=True)
class SessionInvoicesResponse:
    invoices: list[SessionInvoiceStatusResponse]
    continuation_token: str | None = None

    @staticmethod
    def from_dict(data: dict[str, Any]) -> SessionInvoicesResponse:
        raw_invoices = data.get("invoices") if isinstance(data.get("invoices"), list) else []
        return SessionInvoicesResponse(
            invoices=[
                SessionInvoiceStatusResponse.from_dict(item)
                for item in raw_invoices
                if isinstance(item, dict)
            ],
            continuation_token=(
                str(data["continuationToken"])
                if data.get("continuationToken") is not None
                else None
            ),
        )

    def to_dict(self, omit_none: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "invoices": [invoice.to_dict(omit_none=omit_none) for invoice in self.invoices]
        }
        if not omit_none or self.continuation_token is not None:
            payload["continuationToken"] = self.continuation_token
        return payload


@dataclass(frozen=True)
class UnknownApiProblem:
    status: int
    title: str
    detail: str | None = None
    raw: dict[str, Any] | None = None


_WRAPPER_EXPORTS = (
    "BinaryContent",
    "FileMetadata",
    "InvoiceContent",
    "StatusInfo",
    "TokenInfo",
    "AuthenticationChallengeResponse",
    "AuthenticationInitResponse",
    "AuthenticationOperationStatusResponse",
    "AuthenticationTokensResponse",
    "AuthenticationTokenRefreshResponse",
    "LighthouseKsefStatus",
    "LighthouseMessage",
    "LighthouseMessageCategory",
    "LighthouseMessageType",
    "LighthouseStatusResponse",
    "PublicKeyCertificate",
    "OpenOnlineSessionResponse",
    "InvoiceMetadata",
    "QueryInvoicesMetadataResponse",
    "SessionInvoiceStatusResponse",
    "SessionInvoicesResponse",
    "UnknownApiProblem",
)

__all__ = [
    *dict.fromkeys([*_OPENAPI_EXPORTS, *_WRAPPER_EXPORTS]),
]

# `Any` celowo ZOSTAJE w przestrzeni nazw modułu: adnotacje są tu łańcuchami
# (`from __future__ import annotations`), więc `typing.get_type_hints()` — wołane
# m.in. przez narzędzia do introspekcji i serializacji — rozwiązywałoby
# `dict[str, Any]` i kończyło się `NameError: name 'Any' is not defined`
# (dotyczyło `StatusInfo` i `UnknownApiProblem`). Pozostałe nazwy pomocnicze
# w adnotacjach nie występują, więc mogą zniknąć.
for _name in ("Enum", "annotations", "dataclass", "field"):
    globals().pop(_name, None)

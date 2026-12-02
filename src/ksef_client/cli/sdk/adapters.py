from __future__ import annotations

import codecs
import json
import re
import time
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, NoReturn, cast

from ksef_client import models as m
from ksef_client.clients.invoices import INVOICE_QUERY_MAX_RANGE_DAYS
from ksef_client.exceptions import KsefHttpError
from ksef_client.services.crypto import EncryptionData, build_encryption_data, get_file_metadata
from ksef_client.services.workflows import (
    BatchSessionWorkflow,
    ExportWorkflow,
    OnlineSessionWorkflow,
)
from ksef_client.utils.collective_identifier import expand_query_date_bound
from ksef_client.utils.datetime_parsing import try_parse_api_datetime
from ksef_client.utils.zip_utils import build_tar_gz, build_zip

from ..auth.keyring_store import get_tokens
from ..errors import CliError
from ..exit_codes import ExitCode
from ..policies.retry import RetryPolicy, compute_retry_delay_seconds, should_retry
from ..session_store import (
    BatchPayloadSource,
    BatchSessionCheckpoint,
    OnlineSessionCheckpoint,
    batch_manifest,
    save_checkpoint,
    update_checkpoint,
)
from .factory import create_client

_TRANSIENT_UPO_CODES = {404, 409, 425}
_PENDING_STATUS_CODES = {100, 150}
_DEFAULT_INVOICE_QUERY_SUBJECT_TYPES = (
    m.InvoiceQuerySubjectType.SUBJECT1,
    m.InvoiceQuerySubjectType.SUBJECT2,
    m.InvoiceQuerySubjectType.SUBJECT3,
    m.InvoiceQuerySubjectType.SUBJECTAUTHORIZED,
)
_INVOICE_SORT_DATE_FIELDS = {
    m.InvoiceQueryDateType.ISSUE.value: (("issue_date", "issueDate"),),
    m.InvoiceQueryDateType.INVOICING.value: (
        ("invoicing_date", "invoicingDate"),
        ("acquisition_date", "acquisitionDate"),
    ),
    m.InvoiceQueryDateType.PERMANENTSTORAGE.value: (
        ("permanent_storage_date", "permanentStorageDate"),
    ),
}
_COMPRESSION_TYPE_BY_CLI_VALUE = {
    "zip": m.CompressionType.ZIP,
    "targz": m.CompressionType.TARGZ,
    "tar.gz": m.CompressionType.TARGZ,
}
#: Znaki dozwolone w domyślnej nazwie pliku (bez separatorów ścieżki i dwukropka dysku).
_SAFE_FILENAME_CHARS_RE = re.compile(r"[^A-Za-z0-9._-]")
#: Znaczniki dokumentu HTML. Sprawdzamy je po odrzuceniu BOM-u, białych znaków,
#: komentarzy i instrukcji przetwarzania (`<?xml …?>`), bo captive portal potrafi
#: zacząć stronę od `<!-- … -->` albo `<?xml`, a dopiero potem od `<!DOCTYPE html>`.
_HTML_DOCUMENT_PREFIXES = (
    "<!doctype html",
    "<html",
    "<head",
    "<meta",
    "<script",
    "<body",
    "<title",
    "<frameset",
    "<iframe",
)
#: Kodowania rozpoznawane po BOM-ie: portal potrafi odpowiedzieć UTF-16/32,
#: a wtedy znaczniki są przeplatane zerami i porównanie bajt po bajcie ich nie widzi.
#: Używamy kodeków konsumujących BOM (`utf-16`/`utf-32`), żeby znak BOM nie został
#: na początku tekstu i nie przesłonił znacznika.
_HTML_SNIFF_BOMS: tuple[tuple[bytes, str], ...] = (
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
    (codecs.BOM_UTF8, "utf-8-sig"),
)
_HTML_SNIFF_WINDOW_BYTES = 65536
_HTML_SNIFF_TEXT_LIMIT = 4096
_HTML_SNIFF_MAX_STRIPS = 32
_HTML_COMMENT_END = "-->"
_HTML_PROCESSING_INSTRUCTION_END = "?>"


@dataclass(frozen=True)
class SelectedPublicKeyCertificate:
    certificate: str
    public_key_id: str | None = None


def _is_transient_polling_http(status_code: int) -> bool:
    return status_code in _TRANSIENT_UPO_CODES or should_retry(status_code)


def _transient_retry_delay_seconds(
    *,
    attempt: int,
    poll_interval: float,
    exc: KsefHttpError,
) -> float:
    # `Retry-After` jest wypełniane przy każdym statusie ponawialnym (429/502/503/504),
    # nie tylko na `KsefRateLimitError` — wcześniej ponowienie po 503 czekało
    # `poll_interval` zamiast czasu żądanego przez serwer.
    policy = RetryPolicy(
        max_retries=max(1, attempt),
        base_delay_ms=max(1, int(poll_interval * 1000)),
        jitter_ratio=0.0,
    )
    return max(
        poll_interval,
        compute_retry_delay_seconds(
            attempt,
            policy,
            retry_after=exc.retry_after_raw,
            random_value=0.5,
        ),
    )


def _require_access_token(profile: str) -> str:
    tokens = get_tokens(profile)
    if not tokens:
        raise CliError(
            "No stored access token for selected profile.",
            ExitCode.AUTH_ERROR,
            "Run `ksef auth login-token` first.",
        )
    return tokens[0]


_INVOICE_QUERY_MAX_RANGE_DAYS = INVOICE_QUERY_MAX_RANGE_DAYS


def _normalize_date_range(date_from: str | None, date_to: str | None) -> tuple[str, str]:
    def _parse_date(value: str, option_name: str) -> datetime:
        try:
            return datetime.strptime(value, "%Y-%m-%d")
        except ValueError as exc:
            raise CliError(
                f"Invalid {option_name} date.",
                ExitCode.VALIDATION_ERROR,
                "Use format YYYY-MM-DD.",
            ) from exc

    if date_to:
        to_dt = _parse_date(date_to, "--to").replace(
            hour=23, minute=59, second=59, tzinfo=timezone.utc
        )
    else:
        to_dt = datetime.now(timezone.utc).replace(microsecond=0)

    if date_from:
        from_dt = _parse_date(date_from, "--from").replace(
            hour=0, minute=0, second=0, tzinfo=timezone.utc
        )
    else:
        from_dt = (to_dt - timedelta(days=30)).replace(hour=0, minute=0, second=0)

    if from_dt > to_dt:
        raise CliError(
            "Invalid date range.",
            ExitCode.VALIDATION_ERROR,
            "--from must be earlier than or equal to --to.",
        )
    if (to_dt.date() - from_dt.date()).days > _INVOICE_QUERY_MAX_RANGE_DAYS:
        raise CliError(
            "Date range exceeds KSeF limit.",
            ExitCode.VALIDATION_ERROR,
            f"Use a maximum range of {_INVOICE_QUERY_MAX_RANGE_DAYS} days between --from and --to.",
        )

    return from_dt.isoformat().replace("+00:00", "Z"), to_dt.isoformat().replace("+00:00", "Z")


def _require_invoice_query_page_size(value: int) -> int:
    if 10 <= value <= 250:
        return value
    raise CliError(
        "Invalid page size.",
        ExitCode.VALIDATION_ERROR,
        "--page-size must be between 10 and 250.",
    )


def _require_non_negative_page_offset(value: int) -> int:
    if value >= 0:
        return value
    raise CliError(
        "Invalid page offset.",
        ExitCode.VALIDATION_ERROR,
        "--page-offset must be 0 or greater.",
    )


def _safe_default_filename(name: str) -> str:
    """Czyści domyślną nazwę pliku zbudowaną z identyfikatorów zwróconych przez KSeF.

    Numer KSeF oraz referencje sesji, faktury i UPO pochodzą z odpowiedzi API, więc
    ``..\\..\\escaped`` tworzyło plik poza katalogiem ``--out``. Znaki spoza
    ``[A-Za-z0-9._-]`` (m.in. separatory ścieżki i dwukropek dysku) zastępujemy ``_``,
    a nazwy ``.``/``..`` wskazujące na katalog odrzucamy.
    """
    sanitized = _SAFE_FILENAME_CHARS_RE.sub("_", name)
    if sanitized in {"", ".", ".."}:
        return "_"
    return sanitized


def _resolve_output_path(
    out: str,
    *,
    default_filename: str,
) -> Path:
    safe_filename = _safe_default_filename(default_filename)
    path = Path(out)
    if path.exists() and path.is_dir():
        return path / safe_filename
    normalized_out = out.replace("\\", "/")
    if normalized_out.endswith("/"):
        return Path(normalized_out) / safe_filename
    return path


def _decode_for_html_sniff(content: bytes) -> str:
    """Dekoduje początek treści, rozpoznając BOM (UTF-8/16/32) i UTF-16 bez BOM-u."""
    window = content[:_HTML_SNIFF_WINDOW_BYTES]
    for bom, encoding in _HTML_SNIFF_BOMS:
        if window.startswith(bom):
            return window.decode(encoding, errors="replace")
    sample = window[:64]
    if len(sample) >= 4:
        # UTF-16 bez BOM-u: znaki ASCII poprzedzane zerem (`<\x00h\x00t\x00…`).
        if sample[1::2].strip(b"\x00") == b"":
            return window.decode("utf-16-le", errors="replace")
        if sample[0::2].strip(b"\x00") == b"":
            return window.decode("utf-16-be", errors="replace")
    return window.decode("utf-8", errors="replace")


def _html_sniff_head(content: bytes) -> str:
    """Początek treści bez BOM-u, białych znaków, komentarzy i instrukcji `<?…?>`."""
    text = _decode_for_html_sniff(content).replace("\x00", "")
    # `utf-16-le`/`utf-16-be` (ścieżka bez BOM-u) zostawiają ewentualny BOM jako
    # znak U+FEFF, a `str.lstrip()` go nie usuwa — zdejmujemy go jawnie.
    text = text.lstrip("\ufeff").lstrip()
    for _ in range(_HTML_SNIFF_MAX_STRIPS):
        if text.startswith("<!--"):
            end = text.find(_HTML_COMMENT_END)
            if end == -1:
                return text[:_HTML_SNIFF_TEXT_LIMIT]
            text = text[end + len(_HTML_COMMENT_END) :].lstrip()
            continue
        if text.startswith("<?"):
            end = text.find(_HTML_PROCESSING_INSTRUCTION_END)
            if end == -1:
                return text[:_HTML_SNIFF_TEXT_LIMIT]
            text = text[end + len(_HTML_PROCESSING_INSTRUCTION_END) :].lstrip()
            continue
        break
    return text[:_HTML_SNIFF_TEXT_LIMIT]


def _reject_html_payload(content: bytes, *, path: Path) -> None:
    """Blokuje zapis strony HTML w miejscu dokumentu KSeF.

    Captive portal albo proxy potrafi odpowiedzieć kodem 200 i treścią ``text/html``;
    zapisana jako ``upo-*.xml`` strona była raportowana jako sukces, choć nie zawierała
    UPO. Odrzucamy zarówno ``<!DOCTYPE html>``/``<html>``, jak i strony zaczynające się
    od ``<!-- komentarz -->``, ``<?xml``, ``<head>``, ``<meta http-equiv=refresh>``
    czy ``<script>`` — te kształty są typowe dla portali przechwytujących, a żaden
    legalny dokument KSeF (XML faktury, UPO XML, PDF, archiwum, obraz) tak nie wygląda.
    Treść jest najpierw dekodowana (UTF-8/16/32), więc oba warianty kodowania są widziane.
    """
    head = _html_sniff_head(content).lower()
    if head.startswith(_HTML_DOCUMENT_PREFIXES):
        raise CliError(
            f"Expected a KSeF document but received an HTML page: {path}",
            ExitCode.API_ERROR,
            "The response came from a proxy or captive portal; retry on another network.",
        )


def _save_bytes(path: Path, content: bytes, *, overwrite: bool) -> Path:
    _reject_html_payload(content, path=path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        # `mkdir` poza `try` uciekał jako surowy OSError, więc CLI kończyło się
        # nieoczekiwanym kodem wyjścia (UNEXPECTED/6) zamiast czytelnego IO_ERROR.
        raise CliError(
            f"Cannot create output directory: {path.parent}",
            ExitCode.IO_ERROR,
            "Grant write access to the target directory or choose another --out.",
        ) from exc
    if path.exists() and not overwrite:
        raise CliError(
            f"Output file already exists: {path}",
            ExitCode.IO_ERROR,
            "Use --overwrite to replace existing file.",
        )
    try:
        path.write_bytes(content)
    except OSError as exc:
        # Sam zapis też musi być mapowany: zbyt długa nazwa (`WinError 206`),
        # brak miejsca albo brak praw dawały UNEXPECTED/6 zamiast IO_ERROR/8.
        raise CliError(
            f"Cannot write output file: {path}",
            ExitCode.IO_ERROR,
            "Check the target path length, free space and write permissions.",
        ) from exc
    return path


def _safe_child_path(root: Path, relative_path: str) -> Path:
    candidate = (root / relative_path).resolve()
    root_resolved = root.resolve()
    if candidate != root_resolved and root_resolved not in candidate.parents:
        raise CliError(
            "Export package contains unsafe file path.",
            ExitCode.IO_ERROR,
            "Unsafe path from exported archive was blocked.",
        )
    return candidate


def _require_distinct_export_file_names(file_names: Iterable[str]) -> None:
    """Blokuje nazwy plików różniące się wyłącznie wielkością liter.

    Na Windows (i domyślnie na macOS) `Faktura.xml` oraz `faktura.xml` to ten sam
    plik, więc drugi zapis po cichu nadpisywał pierwszy: na dysku zostawał jeden
    XML, a `xml_files_count` raportował dwa. Kolizję zgłaszamy **przed** zapisem,
    bo po fakcie nie da się odtworzyć zgubionej faktury.
    """
    seen: dict[str, str] = {}
    for file_name in file_names:
        key = file_name.casefold()
        previous = seen.get(key)
        if previous is not None and previous != file_name:
            raise CliError(
                f"Export package contains colliding file names: '{previous}' and '{file_name}'.",
                ExitCode.VALIDATION_ERROR,
                "On this filesystem both names point at the same file; unpack the package "
                "on a case-sensitive filesystem and rename the invoices.",
            )
        seen[key] = file_name


def _require_free_export_targets(paths: Sequence[Path]) -> None:
    """Bez `--overwrite` żaden plik docelowy nie może istnieć.

    Sprawdzenie całej listy **przed** pierwszym zapisem nie zostawia częściowego
    eksportu: wcześniej `_metadata.json` był nadpisywany bez ostrzeżenia, a XML-e
    z poprzedniego przebiegu zostawały, więc plik metadanych przestawał opisywać
    katalog (a przy kolizji nazw ginęła faktura).
    """
    for path in paths:
        if path.exists():
            raise CliError(
                f"Output file already exists: {path}",
                ExitCode.IO_ERROR,
                "Use --overwrite to replace existing export files.",
            )


def _export_metadata_bytes(processed: Any) -> bytes:
    """Bajty `_metadata.json` do zapisania: treść z paczki albo wariant awaryjny.

    Paczka KSeF niesie plik metadanych, więc zapisujemy go **verbatim** — rekonstrukcja
    z listy faktur (`{"invoices": [...]}`) gubiła klucze najwyższego poziomu, m.in.
    `isTruncated` i `permanentStorageHwmDate`. Wariant awaryjny (paczka bez metadanych,
    np. pusty eksport) zachowuje dotychczasowy kształt pliku.
    """
    raw = getattr(processed, "metadata_raw", None)
    if isinstance(raw, bytes):
        return raw
    payload = {"invoices": list(processed.metadata_summaries)}
    return json.dumps(payload, ensure_ascii=True, indent=2).encode("utf-8")


def _to_output_payload(value: Any) -> Any:
    if isinstance(value, dict):
        return value
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        return to_dict()
    return value


def _get_value(
    payload: Any,
    attr_name: str,
    json_name: str | None = None,
    default: Any = None,
) -> Any:
    if isinstance(payload, dict):
        key = json_name or attr_name
        return payload.get(key, default)
    return getattr(payload, attr_name, default)


def _as_string_list(values: Any) -> list[str]:
    if not isinstance(values, list):
        return []
    result: list[str] = []
    for item in values:
        value = getattr(item, "value", item)
        result.append(str(value))
    return result


def _extract_reference_number(payload: Any) -> str:
    value = _get_value(payload, "reference_number", "referenceNumber")
    return str(value or "")


def _extract_ksef_number(payload: Any) -> str:
    value = _get_value(payload, "ksef_number", "ksefNumber")
    return str(value or "")


def _upo_pages(payload: Any) -> list[Any]:
    """Zwraca listę stron UPO z ``upo`` (model typowany albo surowy słownik)."""
    pages = payload.get("pages") if isinstance(payload, dict) else getattr(payload, "pages", None)
    return pages if isinstance(pages, list) else []


def _extract_upo_reference(payload: Any) -> str:
    """Wyciąga numer referencyjny UPO z payloadu statusu sesji.

    Kontrakt KSeF nie ma płaskiego pola ``upoReferenceNumber``: ``SessionStatusResponse``
    niesie ``upo`` typu ``UpoResponse``, a numer referencyjny każdej strony to
    ``upo.pages[].referenceNumber``. Wcześniejsza wersja czytała nieistniejące
    ``upoReferenceNumber`` oraz ``upo.referenceNumber``, więc dla prawdziwej
    odpowiedzi zawsze zwracała pusty string i wszystkie przepływy UPO dla paczek
    kończyły się błędem "UPO reference number is not available".
    """
    direct = _get_value(payload, "upo_reference_number", "upoReferenceNumber")
    if direct:
        return str(direct)
    for page in _upo_pages(_get_value(payload, "upo")):
        nested = _get_value(page, "reference_number", "referenceNumber")
        if nested:
            return str(nested)
    return ""


def _parse_certificate_datetime(value: Any) -> datetime | None:
    """Parsuje znacznik czasu certyfikatu (toleruje 7 cyfr ułamka na 3.10).

    API KSeF zwraca np. ``2026-07-11T12:23:56.0154302+00:00``, czego
    ``datetime.fromisoformat`` na Pythonie 3.10 nie przyjmuje. Wcześniejsza
    wersja połykała wtedy ``ValueError`` i zwracała ``None``, przez co filtr
    ważności uznawał **każdy** certyfikat — także wygasły — za aktualny i CLI
    szyfrowało klucz sesji kluczem wycofanym z obiegu.
    """
    if value in {None, ""}:
        return None
    return try_parse_api_datetime(str(value))


def _is_current_certificate(cert: Any, now: datetime) -> bool:
    valid_from_raw = _get_value(cert, "valid_from", "validFrom")
    valid_to_raw = _get_value(cert, "valid_to", "validTo")
    valid_from = _parse_certificate_datetime(valid_from_raw)
    valid_to = _parse_certificate_datetime(valid_to_raw)
    # Nieparsowalna GRANICA (obecna, ale nieczytelna) nie oznacza „ważny
    # bezterminowo" — bezpieczniej odrzucić certyfikat niż użyć niewłaściwego.
    if valid_from_raw not in {None, ""} and valid_from is None:
        return False
    if valid_to_raw not in {None, ""} and valid_to is None:
        return False
    if valid_from is not None and valid_from > now:
        return False
    return not (valid_to is not None and valid_to < now)


def _certificate_sort_key(cert: Any) -> tuple[bool, datetime]:
    valid_from = _parse_certificate_datetime(_get_value(cert, "valid_from", "validFrom"))
    if valid_from is None:
        return (False, datetime.min.replace(tzinfo=timezone.utc))
    return (True, valid_from)


def _select_certificate(certs: list[Any], usage_name: str) -> SelectedPublicKeyCertificate:
    now = datetime.now(timezone.utc)
    candidates = []
    for cert in certs:
        usage = _as_string_list(_get_value(cert, "usage", default=[]))
        certificate = _get_value(cert, "certificate")
        if usage_name in usage and certificate and _is_current_certificate(cert, now):
            candidates.append(cert)
    if candidates:
        selected = max(candidates, key=_certificate_sort_key)
        public_key_id = _get_value(selected, "public_key_id", "publicKeyId")
        return SelectedPublicKeyCertificate(
            certificate=str(_get_value(selected, "certificate")),
            public_key_id=str(public_key_id) if public_key_id is not None else None,
        )
    raise CliError(
        f"Missing KSeF public certificate usage: {usage_name}.",
        ExitCode.API_ERROR,
        "Try again later or verify environment availability.",
    )


def _build_form_code(system_code: str, schema_version: str, form_value: str) -> m.FormCode:
    normalized_system_code = system_code.strip()
    normalized_schema_version = schema_version.strip()
    normalized_form_value = form_value.strip()
    if not normalized_system_code or not normalized_schema_version or not normalized_form_value:
        raise CliError(
            "Invalid form code options.",
            ExitCode.VALIDATION_ERROR,
            "Use non-empty --system-code, --schema-version and --form-value.",
        )

    if (
        normalized_system_code == "FA_RR (1)"
        and normalized_schema_version == "1-1E"
        and normalized_form_value == "RR"
    ):
        normalized_form_value = "FA_RR"

    return m.FormCode(
        system_code=normalized_system_code,
        schema_version=normalized_schema_version,
        value=normalized_form_value,
    )


def _require_invoice_query_subject_type(value: str) -> m.InvoiceQuerySubjectType:
    for candidate in m.InvoiceQuerySubjectType:
        if value == candidate.value:
            return candidate
    raise CliError(
        "Invalid subject type.",
        ExitCode.VALIDATION_ERROR,
        "Use a valid KSeF InvoiceQuerySubjectType value such as Subject1.",
    )


def _require_invoice_query_date_type(value: str) -> m.InvoiceQueryDateType:
    for candidate in m.InvoiceQueryDateType:
        if value == candidate.value:
            return candidate
    raise CliError(
        "Invalid date type.",
        ExitCode.VALIDATION_ERROR,
        "Use a valid KSeF InvoiceQueryDateType value such as Issue.",
    )


def _require_encryption_info(encryption: EncryptionData) -> m.EncryptionInfo:
    encryption_info = getattr(encryption, "encryption_info", None)
    if encryption_info is None:
        raise CliError(
            "Missing encryption metadata.",
            ExitCode.CONFIG_ERROR,
            "Regenerate encryption data before opening a session or export.",
        )
    return encryption_info


def _build_invoice_query_filters(
    *,
    subject_type: m.InvoiceQuerySubjectType,
    date_type: m.InvoiceQueryDateType,
    from_iso: str,
    to_iso: str,
) -> m.InvoiceQueryFilters:
    return m.InvoiceQueryFilters(
        subject_type=subject_type,
        date_range=m.InvoiceQueryDateRange(
            date_type=date_type,
            from_=from_iso,
            to=to_iso,
        ),
    )


def _extract_invoice_items(response: Any) -> list[Any]:
    invoices = _get_value(response, "invoices", default=[]) or []
    if isinstance(response, dict) and not invoices:
        invoices = response.get("invoiceList") or []
    return invoices if isinstance(invoices, list) else []


def _extract_invoice_query_metadata(response: Any) -> tuple[bool, bool, str, str]:
    has_more_raw = _get_value(response, "has_more", "hasMore", None)
    continuation_token = str(
        _get_value(response, "continuation_token", "continuationToken", "") or ""
    )
    has_more = bool(has_more_raw) if has_more_raw is not None else bool(continuation_token)
    is_truncated = bool(_get_value(response, "is_truncated", "isTruncated", False))
    permanent_storage_hwm_date = str(
        _get_value(
            response,
            "permanent_storage_hwm_date",
            "permanentStorageHwmDate",
            "",
        )
        or ""
    )
    return has_more, is_truncated, permanent_storage_hwm_date, continuation_token


def _merge_permanent_storage_hwm_date(current: str, candidate: str) -> str:
    current_value = (current or "").strip()
    candidate_value = (candidate or "").strip()
    if not candidate_value:
        return current_value
    if not current_value:
        return candidate_value

    current_normalized = _normalize_invoice_sort_value(current_value)
    candidate_normalized = _normalize_invoice_sort_value(candidate_value)

    current_valid = _is_iso_datetime(current_value)
    candidate_valid = _is_iso_datetime(candidate_value)

    if current_valid and not candidate_valid:
        return current_value
    if candidate_valid and not current_valid:
        return candidate_value
    if not current_valid and not candidate_valid:
        return current_value

    if candidate_normalized < current_normalized:
        return candidate_value
    return current_value


def _normalize_invoice_sort_value(value: Any) -> str:
    """Sprowadza znacznik daty do UTC, żeby sortowanie było chronologiczne.

    Na Pythonie 3.10 ``datetime.fromisoformat`` nie przyjmuje 7-cyfrowego ułamka
    sekundy, jaki zwraca API KSeF — wtedy funkcja zwracała surowy tekst, a
    sortowanie faktur degradowało się do porządku leksykalnego (różnice stref
    czasowych przestawały być respektowane).
    """
    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    parsed = try_parse_api_datetime(text)
    if parsed is None:
        return text
    return parsed.isoformat()


def _is_iso_datetime(value: str) -> bool:
    return try_parse_api_datetime(value) is not None


def _invoice_identity_key(invoice: Any) -> str:
    for attr_name, json_name in (
        ("ksef_number", "ksefNumber"),
        ("invoice_hash", "invoiceHash"),
    ):
        value = _get_value(invoice, attr_name, json_name)
        if value:
            return f"{json_name}:{value}"
    payload = _to_output_payload(invoice)
    if isinstance(payload, dict):
        return json.dumps(payload, ensure_ascii=True, sort_keys=True)
    return repr(payload)


def _invoice_sort_key(invoice: Any, *, date_type: m.InvoiceQueryDateType) -> tuple[str, str, str]:
    date_value = ""
    for attr_name, json_name in _INVOICE_SORT_DATE_FIELDS.get(date_type.value, ()):
        candidate = _get_value(invoice, attr_name, json_name)
        if candidate:
            date_value = _normalize_invoice_sort_value(candidate)
            break
    reference = str(
        _get_value(invoice, "ksef_number", "ksefNumber")
        or _get_value(invoice, "invoice_number", "invoiceNumber")
        or _get_value(invoice, "invoice_hash", "invoiceHash")
        or ""
    )
    return (
        date_value,
        reference,
        _invoice_identity_key(invoice),
    )


def _query_invoice_metadata_page(
    *,
    client: Any,
    access_token: str,
    subject_type: m.InvoiceQuerySubjectType,
    date_type: m.InvoiceQueryDateType,
    from_iso: str,
    to_iso: str,
    page_size: int,
    page_offset: int,
    sort_order: str,
) -> Any:
    return client.invoices.query_invoice_metadata(
        _build_invoice_query_filters(
            subject_type=subject_type,
            date_type=date_type,
            from_iso=from_iso,
            to_iso=to_iso,
        ),
        access_token=access_token,
        page_offset=page_offset,
        page_size=page_size,
        sort_order=sort_order,
    )


def _query_all_invoice_subject_types(
    *,
    client: Any,
    access_token: str,
    date_type: m.InvoiceQueryDateType,
    from_iso: str,
    to_iso: str,
    page_size: int,
    page_offset: int,
    sort_order: str,
) -> dict[str, Any]:
    normalized_offset = max(page_offset, 0)
    # `--page-offset` to numer strony (tak samo jak `pageOffset` w KSeF), więc
    # początek wycinka to numer strony razy rozmiar strony. Wcześniej traktowano
    # go jak przesunięcie w rekordach, a do API wysyłano numer strony równy
    # przesunięciu — czyli `--page-offset 10` pobierało 11. stronę zamiast
    # jedenastej dziesiątki rekordów.
    item_offset = normalized_offset * page_size if page_size > 0 else normalized_offset
    limit = None if page_size <= 0 else item_offset + page_size + 1
    reverse_order = sort_order.casefold() == "desc"

    stream_states: list[dict[str, Any]] = [
        {
            "subject_type": subject_type,
            # Numer strony API (`pageOffset`), nie przesunięcie w rekordach.
            "next_offset": 0,
            "invoices": [],
            "index": 0,
            "exhausted": False,
        }
        for subject_type in _DEFAULT_INVOICE_QUERY_SUBJECT_TYPES
    ]
    aggregated: list[Any] = []
    dedupe_keys: set[str] = set()
    aggregated_is_truncated = False
    permanent_storage_hwm_date = ""

    def _load_next_page(state: dict[str, Any]) -> None:
        nonlocal aggregated_is_truncated
        nonlocal permanent_storage_hwm_date

        if state["exhausted"]:  # pragma: no cover - defensive guard
            return

        response = _query_invoice_metadata_page(
            client=client,
            access_token=access_token,
            subject_type=state["subject_type"],
            date_type=date_type,
            from_iso=from_iso,
            to_iso=to_iso,
            page_size=page_size,
            page_offset=state["next_offset"],
            sort_order=sort_order,
        )
        invoices = _extract_invoice_items(response)
        has_more_raw = _get_value(response, "has_more", "hasMore", None)
        _, is_truncated, hwm_date, _ = _extract_invoice_query_metadata(response)
        state["invoices"] = invoices
        state["index"] = 0
        state["next_offset"] += 1

        aggregated_is_truncated = aggregated_is_truncated or is_truncated
        permanent_storage_hwm_date = _merge_permanent_storage_hwm_date(
            permanent_storage_hwm_date,
            hwm_date,
        )

        if not invoices:
            state["exhausted"] = True
            return
        if page_size <= 0:
            state["exhausted"] = True
            return
        if has_more_raw is not None:
            state["exhausted"] = not bool(has_more_raw)
            return
        if len(invoices) < page_size:
            state["exhausted"] = True

    def _ensure_stream_head(state: dict[str, Any]) -> bool:
        while True:
            if state["index"] < len(state["invoices"]):
                return True
            if state["exhausted"]:
                return False
            _load_next_page(state)

    while True:
        if limit is not None and len(aggregated) >= limit:
            break
        available_states = [state for state in stream_states if _ensure_stream_head(state)]
        if not available_states:
            break
        selected_state = (
            max(
                available_states,
                key=lambda state: _invoice_sort_key(
                    state["invoices"][state["index"]],
                    date_type=date_type,
                ),
            )
            if reverse_order
            else min(
                available_states,
                key=lambda state: _invoice_sort_key(
                    state["invoices"][state["index"]],
                    date_type=date_type,
                ),
            )
        )
        invoice = selected_state["invoices"][selected_state["index"]]
        selected_state["index"] += 1
        invoice_key = _invoice_identity_key(invoice)
        if invoice_key in dedupe_keys:
            continue
        dedupe_keys.add(invoice_key)
        aggregated.append(invoice)

    if page_size <= 0:
        items = aggregated[item_offset:]
        has_more = False
    else:
        page_end = item_offset + page_size
        items = aggregated[item_offset:page_end]
        has_more = len(aggregated) > page_end

    return {
        "items": items,
        "has_more": has_more,
        "is_truncated": aggregated_is_truncated,
        "permanent_storage_hwm_date": permanent_storage_hwm_date,
    }


def _load_invoice_xml(path: str) -> bytes:
    invoice_path = Path(path)
    if not invoice_path.exists() or not invoice_path.is_file():
        raise CliError(
            f"Invoice file does not exist: {invoice_path}",
            ExitCode.IO_ERROR,
            "Use --invoice with an existing XML file path.",
        )
    content = invoice_path.read_bytes()
    if not content:
        raise CliError(
            "Invoice file is empty.",
            ExitCode.IO_ERROR,
            "Provide a non-empty invoice XML file.",
        )
    return content


def _load_batch_zip(zip_path: str) -> bytes:
    path = Path(zip_path)
    if not path.exists() or not path.is_file():
        raise CliError(
            f"ZIP file does not exist: {path}",
            ExitCode.IO_ERROR,
            "Use --zip with an existing ZIP file path.",
        )
    data = path.read_bytes()
    if not data:
        raise CliError(
            "ZIP file is empty.",
            ExitCode.IO_ERROR,
            "Provide a non-empty ZIP file.",
        )
    return data


def _load_batch_tar_gz(tar_gz_path: str) -> bytes:
    path = Path(tar_gz_path)
    if not path.exists() or not path.is_file():
        raise CliError(
            f"TarGz file does not exist: {path}",
            ExitCode.IO_ERROR,
            "Use --tar-gz with an existing tar.gz file path.",
        )
    data = path.read_bytes()
    if not data:
        raise CliError(
            "TarGz file is empty.",
            ExitCode.IO_ERROR,
            "Provide a non-empty tar.gz file.",
        )
    return data


def _collect_xml_files(directory: str) -> dict[str, bytes]:
    root = Path(directory)
    if not root.exists() or not root.is_dir():
        raise CliError(
            f"Directory does not exist: {root}",
            ExitCode.IO_ERROR,
            "Use --dir with an existing directory path.",
        )

    files: dict[str, bytes] = {}
    for file_path in sorted(root.rglob("*.xml")):
        if file_path.is_file():
            rel = file_path.relative_to(root).as_posix()
            files[rel] = file_path.read_bytes()

    if not files:
        raise CliError(
            "No XML files found in batch directory.",
            ExitCode.VALIDATION_ERROR,
            "Add XML invoices to directory or use --zip/--tar-gz.",
        )

    return files


def _build_zip_from_directory(directory: str) -> bytes:
    return build_zip(_collect_xml_files(directory))


def _build_tar_gz_from_directory(directory: str) -> bytes:
    return build_tar_gz(_collect_xml_files(directory))


def _require_cli_compression_type(value: str) -> m.CompressionType:
    compression_type = _COMPRESSION_TYPE_BY_CLI_VALUE.get(value.strip().lower())
    if compression_type is None:
        raise CliError(
            "Invalid compression type.",
            ExitCode.VALIDATION_ERROR,
            "Use zip or targz.",
        )
    return compression_type


def _download_and_process_export_package(
    workflow: Any,
    package: Any,
    encryption: EncryptionData,
) -> Any:
    return workflow.download_and_process_package(package, encryption)


def _export_package_compression_type(
    package: Any,
    requested: m.CompressionType,
) -> str:
    package_type = getattr(package, "compression_type", None)
    if package_type is None:
        return requested.value
    if isinstance(package_type, m.CompressionType):
        return package_type.value
    return str(package_type)


@contextmanager
def _create_client_collecting_system_warnings(
    base_url: str,
    *,
    access_token: str | None,
) -> Iterator[tuple[Any, list[str]]]:
    system_warnings: list[str] = []
    try:
        with create_client(
            base_url,
            access_token=access_token,
            system_warning_handler=system_warnings.append,
        ) as client:
            yield client, system_warnings
    except TypeError as exc:
        if "system_warning_handler" not in str(exc):
            raise
        with create_client(base_url, access_token=access_token) as client:
            yield client, system_warnings


def _build_batch_payload_source(
    *,
    zip_path: str | None,
    tar_gz_path: str | None = None,
    directory: str | None,
    zip_bytes: bytes | None = None,
    archive_bytes: bytes | None = None,
    compression_type: m.CompressionType = m.CompressionType.ZIP,
) -> BatchPayloadSource:
    payload_bytes = archive_bytes if archive_bytes is not None else zip_bytes
    if payload_bytes is None:
        raise ValueError("Batch archive payload is required.")
    if zip_path or tar_gz_path:
        source_path = zip_path or tar_gz_path or ""
        path = str(Path(source_path).resolve())
        source_kind = "zip" if zip_path else "tar_gz"
    else:
        path = str(Path(directory or "").resolve())
        source_kind = (
            "tar_gz_directory" if compression_type is m.CompressionType.TARGZ else "directory"
        )
    metadata = get_file_metadata(payload_bytes)
    return BatchPayloadSource(
        kind=source_kind,
        path=path,
        source_sha256_base64=metadata.sha256_base64,
        source_size=metadata.file_size,
    )


def _validate_polling_options(poll_interval: float, max_attempts: int) -> None:
    if poll_interval <= 0:
        raise CliError(
            "Invalid poll interval.",
            ExitCode.VALIDATION_ERROR,
            "--poll-interval must be greater than zero.",
        )
    if max_attempts <= 0:
        raise CliError(
            "Invalid max attempts.",
            ExitCode.VALIDATION_ERROR,
            "--max-attempts must be greater than zero.",
        )


def _extract_status_fields(payload: Any) -> tuple[int, str, str]:
    status = _get_value(payload, "status", default={}) or {}
    code = int(_get_value(status, "code", default=0) or 0)
    description = str(_get_value(status, "description", default="") or "")
    details = _get_value(status, "details", default=[]) or []
    details_text = ", ".join(str(item) for item in details) if isinstance(details, list) else ""
    return code, description, details_text


def _wait_for_invoice_status(
    *,
    client: Any,
    session_ref: str,
    invoice_ref: str,
    access_token: str,
    poll_interval: float,
    max_attempts: int,
) -> Any:
    for _ in range(max_attempts):
        try:
            status_payload = client.sessions.get_session_invoice_status(
                session_ref,
                invoice_ref,
                access_token=access_token,
            )
        except KsefHttpError as exc:
            if _is_transient_polling_http(exc.status_code):
                time.sleep(poll_interval)
                continue
            raise
        code, description, details = _extract_status_fields(status_payload)
        if code == 200:
            return status_payload
        if code in _PENDING_STATUS_CODES:
            time.sleep(poll_interval)
            continue
        message = f"Invoice processing failed with status {code}."
        hint = description
        if details:
            hint = f"{description} Details: {details}".strip()
        raise CliError(message, ExitCode.API_ERROR, hint or None)

    raise CliError(
        "Invoice status is not ready within max attempts.",
        ExitCode.RETRY_EXHAUSTED,
        "Increase --max-attempts or retry later.",
    )


def _wait_for_invoice_upo(
    *,
    client: Any,
    session_ref: str,
    invoice_ref: str,
    access_token: str,
    poll_interval: float,
    max_attempts: int,
) -> bytes:
    for _ in range(max_attempts):
        try:
            upo_bytes = client.sessions.get_session_invoice_upo_by_ref(
                session_ref,
                invoice_ref,
                access_token=access_token,
            )
            if upo_bytes:
                return upo_bytes
        except KsefHttpError as exc:
            if not _is_transient_polling_http(exc.status_code):
                raise
        time.sleep(poll_interval)

    raise CliError(
        "Invoice UPO is not available within max attempts.",
        ExitCode.RETRY_EXHAUSTED,
        "Increase --max-attempts or retry later.",
    )


def _wait_for_session_status(
    *,
    client: Any,
    session_ref: str,
    access_token: str,
    poll_interval: float,
    max_attempts: int,
) -> Any:
    for _ in range(max_attempts):
        try:
            status_payload = client.sessions.get_session_status(
                session_ref, access_token=access_token
            )
        except KsefHttpError as exc:
            if _is_transient_polling_http(exc.status_code):
                time.sleep(poll_interval)
                continue
            raise
        code, description, details = _extract_status_fields(status_payload)
        if code == 200:
            return status_payload
        if code in _PENDING_STATUS_CODES:
            time.sleep(poll_interval)
            continue
        message = f"Session processing failed with status {code}."
        hint = description
        if details:
            hint = f"{description} Details: {details}".strip()
        raise CliError(message, ExitCode.API_ERROR, hint or None)

    raise CliError(
        "Session status is not ready within max attempts.",
        ExitCode.RETRY_EXHAUSTED,
        "Increase --max-attempts or retry later.",
    )


def _wait_for_batch_upo(
    *,
    client: Any,
    session_ref: str,
    upo_ref: str,
    access_token: str,
    poll_interval: float,
    max_attempts: int,
) -> bytes:
    for _ in range(max_attempts):
        try:
            upo_bytes = client.sessions.get_session_upo(
                session_ref, upo_ref, access_token=access_token
            )
            if upo_bytes:
                return upo_bytes
        except KsefHttpError as exc:
            if not _is_transient_polling_http(exc.status_code):
                raise
        time.sleep(poll_interval)

    raise CliError(
        "Batch UPO is not available within max attempts.",
        ExitCode.RETRY_EXHAUSTED,
        "Run `ksef upo wait --session-ref <SESSION_REF> --batch-auto`.",
    )


def _wait_for_export_status(
    *,
    client: Any,
    reference_number: str,
    access_token: str,
    poll_interval: float,
    max_attempts: int,
) -> Any:
    for attempt in range(1, max_attempts + 1):
        try:
            payload = client.invoices.get_export_status(reference_number, access_token=access_token)
        except KsefHttpError as exc:
            if _is_transient_polling_http(exc.status_code):
                time.sleep(
                    _transient_retry_delay_seconds(
                        attempt=attempt,
                        poll_interval=poll_interval,
                        exc=exc,
                    )
                )
                continue
            raise
        code, description, details = _extract_status_fields(payload)
        if code == 200:
            return payload
        if code in _PENDING_STATUS_CODES:
            time.sleep(poll_interval)
            continue
        hint = description
        if details:
            hint = f"{description} Details: {details}".strip()
        raise CliError(
            f"Export failed with status {code}.",
            ExitCode.API_ERROR,
            hint or None,
        )

    raise CliError(
        "Export status is not ready within max attempts.",
        ExitCode.RETRY_EXHAUSTED,
        "Increase --max-attempts or retry later.",
    )


def get_lighthouse_status(
    *,
    profile: str,
    base_url: str,
    lighthouse_base_url: str | None = None,
) -> dict[str, Any]:
    _ = profile
    with create_client(
        base_url,
        base_lighthouse_url=lighthouse_base_url,
    ) as client:
        status = client.lighthouse.get_status()

    messages = [message.to_dict() for message in (status.messages or [])]
    return {
        "status": status.status.value,
        "messages": messages,
    }


def get_lighthouse_messages(
    *,
    profile: str,
    base_url: str,
    lighthouse_base_url: str | None = None,
) -> dict[str, Any]:
    _ = profile
    with create_client(
        base_url,
        base_lighthouse_url=lighthouse_base_url,
    ) as client:
        messages = client.lighthouse.get_messages()

    items = [message.to_dict() for message in messages]
    return {
        "count": len(items),
        "items": items,
    }


def list_invoices(
    *,
    profile: str,
    base_url: str,
    date_from: str | None,
    date_to: str | None,
    subject_type: str | None,
    date_type: str,
    page_size: int,
    page_offset: int,
    sort_order: str,
) -> dict[str, Any]:
    access_token = _require_access_token(profile)
    normalized_page_size = _require_invoice_query_page_size(page_size)
    normalized_page_offset = _require_non_negative_page_offset(page_offset)
    from_iso, to_iso = _normalize_date_range(date_from, date_to)
    resolved_date_type = _require_invoice_query_date_type(date_type)

    with create_client(base_url, access_token=access_token) as client:
        continuation_token = ""
        has_more = False
        is_truncated = False
        permanent_storage_hwm_date = ""
        if subject_type is None:
            aggregated = _query_all_invoice_subject_types(
                client=client,
                access_token=access_token,
                date_type=resolved_date_type,
                from_iso=from_iso,
                to_iso=to_iso,
                page_size=normalized_page_size,
                page_offset=normalized_page_offset,
                sort_order=sort_order,
            )
            invoices = aggregated["items"]
            has_more = bool(aggregated["has_more"])
            is_truncated = bool(aggregated["is_truncated"])
            permanent_storage_hwm_date = str(aggregated["permanent_storage_hwm_date"] or "")
        else:
            response = _query_invoice_metadata_page(
                client=client,
                access_token=access_token,
                subject_type=_require_invoice_query_subject_type(subject_type),
                date_type=resolved_date_type,
                from_iso=from_iso,
                to_iso=to_iso,
                page_size=normalized_page_size,
                page_offset=normalized_page_offset,
                sort_order=sort_order,
            )
            invoices = _extract_invoice_items(response)
            has_more, is_truncated, permanent_storage_hwm_date, continuation_token = (
                _extract_invoice_query_metadata(response)
            )
    return {
        "count": len(invoices),
        "from": from_iso,
        "to": to_iso,
        "items": [_to_output_payload(item) for item in invoices],
        "continuation_token": continuation_token or "",
        "has_more": bool(has_more),
        "is_truncated": bool(is_truncated),
        "permanent_storage_hwm_date": permanent_storage_hwm_date or "",
    }


def download_invoice(
    *,
    profile: str,
    base_url: str,
    ksef_number: str,
    out: str,
    as_format: str,
    overwrite: bool,
) -> dict[str, Any]:
    access_token = _require_access_token(profile)
    if as_format not in {"xml", "bytes"}:
        raise CliError(
            "Unsupported format.",
            ExitCode.VALIDATION_ERROR,
            "Use --as xml or --as bytes.",
        )

    suffix = ".xml" if as_format == "xml" else ".bin"
    out_path = _resolve_output_path(out, default_filename=f"{ksef_number}{suffix}")

    with create_client(base_url, access_token=access_token) as client:
        downloaded: Any
        if as_format == "xml":
            downloaded = client.invoices.get_invoice(ksef_number, access_token=access_token)
            content: bytes = downloaded.content.encode("utf-8")
        else:
            downloaded = client.invoices.get_invoice_bytes(
                ksef_number, access_token=access_token
            )
            content = downloaded.content
        hash_value = downloaded.sha256_base64 or ""
        acquisition_date = getattr(downloaded, "acquisition_date", None) or ""
        permanent_storage_date = getattr(downloaded, "permanent_storage_date", None) or ""

    saved_path = _save_bytes(out_path, content, overwrite=overwrite)
    return {
        "ksef_number": ksef_number,
        "path": str(saved_path),
        "sha256_base64": hash_value,
        "acquisition_date": acquisition_date,
        "permanent_storage_date": permanent_storage_date,
        "bytes": len(content),
    }


def get_upo(
    *,
    profile: str,
    base_url: str,
    session_ref: str,
    invoice_ref: str | None,
    ksef_number: str | None,
    upo_ref: str | None,
    out: str,
    overwrite: bool,
) -> dict[str, Any]:
    access_token = _require_access_token(profile)
    selected = [bool(invoice_ref), bool(ksef_number), bool(upo_ref)]
    if sum(1 for flag in selected if flag) != 1:
        raise CliError(
            "Select exactly one identifier for UPO download.",
            ExitCode.VALIDATION_ERROR,
            "Use one of: --invoice-ref, --ksef-number, --upo-ref.",
        )

    with create_client(base_url, access_token=access_token) as client:
        if invoice_ref:
            upo_bytes = client.sessions.get_session_invoice_upo_by_ref(
                session_ref, invoice_ref, access_token=access_token
            )
            default_name = f"upo-{session_ref}-{invoice_ref}.xml"
        elif ksef_number:
            upo_bytes = client.sessions.get_session_invoice_upo_by_ksef(
                session_ref, ksef_number, access_token=access_token
            )
            default_name = f"upo-{session_ref}-{ksef_number}.xml"
        else:
            upo_bytes = client.sessions.get_session_upo(
                session_ref, str(upo_ref), access_token=access_token
            )
            default_name = f"upo-{session_ref}-{upo_ref}.xml"

    path = _resolve_output_path(out, default_filename=default_name)
    saved_path = _save_bytes(path, upo_bytes, overwrite=overwrite)
    return {
        "session_ref": session_ref,
        "path": str(saved_path),
        "bytes": len(upo_bytes),
    }


def wait_for_upo(
    *,
    profile: str,
    base_url: str,
    session_ref: str,
    invoice_ref: str | None,
    upo_ref: str | None,
    batch_auto: bool,
    poll_interval: float,
    max_attempts: int,
    out: str | None,
    overwrite: bool = False,
) -> dict[str, Any]:
    access_token = _require_access_token(profile)
    _validate_polling_options(poll_interval, max_attempts)

    selected = [bool(invoice_ref), bool(upo_ref), bool(batch_auto)]
    if sum(1 for flag in selected if flag) != 1:
        raise CliError(
            "Select exactly one wait mode.",
            ExitCode.VALIDATION_ERROR,
            "Use one of: --invoice-ref, --upo-ref, --batch-auto.",
        )

    with create_client(base_url, access_token=access_token) as client:
        detected_upo_ref: str | None = upo_ref
        for _ in range(max_attempts):
            if invoice_ref:
                try:
                    status = client.sessions.get_session_invoice_status(
                        session_ref, invoice_ref, access_token=access_token
                    )
                except KsefHttpError as exc:
                    if _is_transient_polling_http(exc.status_code):
                        time.sleep(poll_interval)
                        continue
                    raise
                code, _, _ = _extract_status_fields(status)
                if code == 200:
                    upo_bytes = client.sessions.get_session_invoice_upo_by_ref(
                        session_ref, invoice_ref, access_token=access_token
                    )
                    target = (
                        _save_bytes(
                            _resolve_output_path(
                                out or ".",
                                default_filename=f"upo-{session_ref}-{invoice_ref}.xml",
                            ),
                            upo_bytes,
                            overwrite=overwrite,
                        )
                        if out
                        else None
                    )
                    return {
                        "session_ref": session_ref,
                        "invoice_ref": invoice_ref,
                        "path": str(target) if target else "",
                        "bytes": len(upo_bytes),
                    }

            elif detected_upo_ref:
                try:
                    upo_bytes = client.sessions.get_session_upo(
                        session_ref, detected_upo_ref, access_token=access_token
                    )
                except KsefHttpError as exc:
                    if _is_transient_polling_http(exc.status_code):
                        time.sleep(poll_interval)
                        continue
                    raise
                target = (
                    _save_bytes(
                        _resolve_output_path(
                            out or ".",
                            default_filename=f"upo-{session_ref}-{detected_upo_ref}.xml",
                        ),
                        upo_bytes,
                        overwrite=overwrite,
                    )
                    if out
                    else None
                )
                return {
                    "session_ref": session_ref,
                    "upo_ref": detected_upo_ref,
                    "path": str(target) if target else "",
                    "bytes": len(upo_bytes),
                }

            else:
                try:
                    session_status = client.sessions.get_session_status(
                        session_ref,
                        access_token=access_token,
                    )
                except KsefHttpError as exc:
                    if _is_transient_polling_http(exc.status_code):
                        time.sleep(poll_interval)
                        continue
                    raise
                detected_upo_ref = _extract_upo_reference(session_status) or None

            time.sleep(poll_interval)

    raise CliError(
        "UPO is not available within max attempts.",
        ExitCode.RETRY_EXHAUSTED,
        "Increase --max-attempts or retry later.",
    )


def send_online_invoice(
    *,
    profile: str,
    base_url: str,
    invoice: str,
    system_code: str,
    schema_version: str,
    form_value: str,
    upo_v43: bool,
    wait_status: bool,
    wait_upo: bool,
    poll_interval: float,
    max_attempts: int,
    save_upo: str | None,
    save_session: str | None = None,
    save_upo_overwrite: bool = False,
) -> dict[str, Any]:
    access_token = _require_access_token(profile)
    if save_upo and not wait_upo:
        raise CliError(
            "Option --save-upo requires --wait-upo.",
            ExitCode.VALIDATION_ERROR,
            "Use --wait-upo when saving UPO from send command.",
        )
    if wait_status or wait_upo:
        _validate_polling_options(poll_interval, max_attempts)

    form_code = _build_form_code(system_code, schema_version, form_value)
    invoice_xml = _load_invoice_xml(invoice)

    with create_client(base_url, access_token=access_token) as client:
        certs = client.security.get_public_key_certificates()
        symmetric_cert = _select_certificate(certs, "SymmetricKeyEncryption")
        workflow = OnlineSessionWorkflow(client.sessions)

        session = workflow.open_session(
            form_code=form_code,
            public_certificate=symmetric_cert.certificate,
            public_key_id=symmetric_cert.public_key_id,
            access_token=access_token,
            upo_v43=upo_v43,
        )
        session_ref = session.session_reference_number
        checkpoint: OnlineSessionCheckpoint | None = None
        if save_session is not None:
            checkpoint = OnlineSessionCheckpoint(
                id=save_session,
                profile=profile,
                base_url=base_url,
                stage="opened",
                session_state=session.get_state(),
            )
            try:
                save_checkpoint(checkpoint, overwrite=False)
            except Exception:
                with suppress(Exception):
                    session.close(access_token=access_token)
                raise

        send_error: Exception | None = None
        try:
            if checkpoint is None:
                send_response = workflow.send_invoice(
                    session_reference_number=session_ref,
                    invoice_xml=invoice_xml,
                    encryption_data=session.encryption_data,
                    access_token=access_token,
                )
            else:
                send_response = session.send_invoice(invoice_xml, access_token=access_token)
            invoice_ref = _extract_reference_number(send_response)
            if not invoice_ref:
                raise CliError(
                    "Send response does not contain invoice reference number.",
                    ExitCode.API_ERROR,
                    "Check KSeF response payload.",
                )

            result: dict[str, Any] = {
                "session_ref": session_ref,
                "invoice_ref": invoice_ref,
            }
            if checkpoint is not None:
                sent_invoice_refs = list(checkpoint.sent_invoice_refs)
                if invoice_ref not in sent_invoice_refs:
                    sent_invoice_refs.append(invoice_ref)
                checkpoint = cast(
                    OnlineSessionCheckpoint,
                    update_checkpoint(
                        checkpoint,
                        stage="invoice_sent",
                        last_invoice_ref=invoice_ref,
                        sent_invoice_refs=sent_invoice_refs,
                    ),
                )
                result["session_id"] = checkpoint.id

            if wait_status or wait_upo:
                status_payload = _wait_for_invoice_status(
                    client=client,
                    session_ref=session_ref,
                    invoice_ref=invoice_ref,
                    access_token=access_token,
                    poll_interval=poll_interval,
                    max_attempts=max_attempts,
                )
                code, description, _ = _extract_status_fields(status_payload)
                result["status_code"] = code
                result["status_description"] = description
                result["ksef_number"] = _extract_ksef_number(status_payload)

            if wait_upo:
                upo_bytes = _wait_for_invoice_upo(
                    client=client,
                    session_ref=session_ref,
                    invoice_ref=invoice_ref,
                    access_token=access_token,
                    poll_interval=poll_interval,
                    max_attempts=max_attempts,
                )
                result["upo_bytes"] = len(upo_bytes)
                if save_upo:
                    upo_path = _save_bytes(
                        _resolve_output_path(
                            save_upo,
                            default_filename=f"upo-{session_ref}-{invoice_ref}.xml",
                        ),
                        upo_bytes,
                        overwrite=save_upo_overwrite,
                    )
                    result["upo_path"] = str(upo_path)
                else:
                    result["upo_path"] = ""

            return result
        except Exception as exc:
            send_error = exc
            raise
        finally:
            if checkpoint is not None:
                if send_error is None:
                    session.close(access_token=access_token)
                    _ = update_checkpoint(checkpoint, stage="closed")
            elif send_error is None:
                workflow.close_session(session_ref, access_token)
            else:
                with suppress(Exception):
                    workflow.close_session(session_ref, access_token)


def send_batch_invoices(
    *,
    profile: str,
    base_url: str,
    zip_path: str | None,
    tar_gz_path: str | None = None,
    directory: str | None,
    archive_format: str = "zip",
    system_code: str,
    schema_version: str,
    form_value: str,
    parallelism: int,
    upo_v43: bool,
    wait_status: bool,
    wait_upo: bool,
    poll_interval: float,
    max_attempts: int,
    save_upo: str | None,
    save_session: str | None = None,
    save_upo_overwrite: bool = False,
) -> dict[str, Any]:
    access_token = _require_access_token(profile)
    selected = [bool(zip_path), bool(tar_gz_path), bool(directory)]
    if sum(1 for flag in selected if flag) != 1:
        raise CliError(
            "Select exactly one batch input source.",
            ExitCode.VALIDATION_ERROR,
            "Use one of: --zip, --tar-gz or --dir.",
        )
    compression_type = _require_cli_compression_type("targz" if tar_gz_path else archive_format)
    if parallelism <= 0:
        raise CliError(
            "Invalid parallelism.",
            ExitCode.VALIDATION_ERROR,
            "--parallelism must be greater than zero.",
        )
    if save_upo and not wait_upo:
        raise CliError(
            "Option --save-upo requires --wait-upo.",
            ExitCode.VALIDATION_ERROR,
            "Use --wait-upo when saving UPO from send command.",
        )
    if wait_status or wait_upo:
        _validate_polling_options(poll_interval, max_attempts)

    form_code = _build_form_code(system_code, schema_version, form_value)
    if zip_path:
        archive_bytes = _load_batch_zip(zip_path)
    elif tar_gz_path:
        archive_bytes = _load_batch_tar_gz(tar_gz_path)
    elif compression_type is m.CompressionType.TARGZ:
        archive_bytes = _build_tar_gz_from_directory(directory or "")
    else:
        archive_bytes = _build_zip_from_directory(directory or "")
    payload_source_kwargs: dict[str, Any] = {
        "zip_path": zip_path,
        "directory": directory,
        "zip_bytes": archive_bytes,
        "compression_type": compression_type,
    }
    if tar_gz_path is not None:
        payload_source_kwargs["tar_gz_path"] = tar_gz_path
    payload_source = _build_batch_payload_source(**payload_source_kwargs)
    manifest = batch_manifest(archive_bytes, compression_type) if save_session is not None else None

    with _create_client_collecting_system_warnings(
        base_url,
        access_token=access_token,
    ) as (client, system_warnings):
        certs = client.security.get_public_key_certificates()
        symmetric_cert = _select_certificate(certs, "SymmetricKeyEncryption")
        workflow = BatchSessionWorkflow(client.sessions, client.http_client)
        checkpoint: BatchSessionCheckpoint | None = None
        if save_session is None:
            session_ref = workflow.open_upload_and_close(
                form_code=form_code,
                zip_bytes=archive_bytes if compression_type is m.CompressionType.ZIP else None,
                archive_bytes=(
                    archive_bytes if compression_type is m.CompressionType.TARGZ else None
                ),
                compression_type=compression_type,
                public_certificate=symmetric_cert.certificate,
                public_key_id=symmetric_cert.public_key_id,
                access_token=access_token,
                upo_v43=upo_v43,
                parallelism=parallelism,
            )
        else:
            session = workflow.open_session(
                form_code=form_code,
                zip_bytes=archive_bytes if compression_type is m.CompressionType.ZIP else None,
                archive_bytes=(
                    archive_bytes if compression_type is m.CompressionType.TARGZ else None
                ),
                compression_type=compression_type,
                public_certificate=symmetric_cert.certificate,
                public_key_id=symmetric_cert.public_key_id,
                access_token=access_token,
                upo_v43=upo_v43,
            )
            checkpoint = BatchSessionCheckpoint(
                id=save_session,
                profile=profile,
                base_url=base_url,
                stage="opened",
                session_state=session.get_state(),
                payload_source=payload_source,
                invoice_manifest=manifest,
            )
            try:
                save_checkpoint(checkpoint, overwrite=False)
            except Exception:
                with suppress(Exception):
                    session.close(access_token=access_token)
                raise

            uploaded_ordinals: list[int] = []

            def _progress(ordinal_number: int) -> None:
                nonlocal checkpoint
                if checkpoint is None:
                    return
                if ordinal_number not in uploaded_ordinals:
                    uploaded_ordinals.append(ordinal_number)
                    uploaded_ordinals.sort()
                    checkpoint = cast(
                        BatchSessionCheckpoint,
                        update_checkpoint(
                            checkpoint,
                            stage="uploading",
                            uploaded_ordinals=list(uploaded_ordinals),
                        ),
                    )

            session.upload_parts(parallelism=parallelism, progress_callback=_progress)
            checkpoint = cast(
                BatchSessionCheckpoint,
                update_checkpoint(
                    checkpoint,
                    stage="uploaded",
                    uploaded_ordinals=list(uploaded_ordinals),
                ),
            )
            session.close(access_token=access_token)
            checkpoint = cast(BatchSessionCheckpoint, update_checkpoint(checkpoint, stage="closed"))
            session_ref = session.reference_number

        result: dict[str, Any] = {
            "session_ref": session_ref,
            "compression_type": compression_type.value,
        }
        if checkpoint is not None:
            result["session_id"] = checkpoint.id

        if wait_status or wait_upo:
            session_status = _wait_for_session_status(
                client=client,
                session_ref=session_ref,
                access_token=access_token,
                poll_interval=poll_interval,
                max_attempts=max_attempts,
            )
            code, description, _ = _extract_status_fields(session_status)
            result["status_code"] = code
            result["status_description"] = description

            upo_ref = _extract_upo_reference(session_status)
            result["upo_ref"] = str(upo_ref or "")
            if checkpoint is not None:
                checkpoint = cast(
                    BatchSessionCheckpoint,
                    update_checkpoint(checkpoint, last_upo_ref=str(upo_ref or "") or None),
                )

            if wait_upo:
                if not upo_ref:
                    raise CliError(
                        "UPO reference number is not available in session status.",
                        ExitCode.RETRY_EXHAUSTED,
                        "Run `ksef upo wait --session-ref <SESSION_REF> --batch-auto`.",
                    )
                upo_bytes = _wait_for_batch_upo(
                    client=client,
                    session_ref=session_ref,
                    upo_ref=str(upo_ref),
                    access_token=access_token,
                    poll_interval=poll_interval,
                    max_attempts=max_attempts,
                )
                result["upo_bytes"] = len(upo_bytes)
                if save_upo:
                    upo_path = _save_bytes(
                        _resolve_output_path(
                            save_upo,
                            default_filename=f"upo-{session_ref}-{upo_ref}.xml",
                        ),
                        upo_bytes,
                        overwrite=save_upo_overwrite,
                    )
                    result["upo_path"] = str(upo_path)
                else:
                    result["upo_path"] = ""

        if system_warnings:
            result["system_warnings"] = list(system_warnings)
        return result


def get_send_status(
    *,
    profile: str,
    base_url: str,
    session_ref: str,
    invoice_ref: str | None,
) -> dict[str, Any]:
    access_token = _require_access_token(profile)
    with create_client(base_url, access_token=access_token) as client:
        payload: Any
        if invoice_ref:
            payload = client.sessions.get_session_invoice_status(
                session_ref,
                invoice_ref,
                access_token=access_token,
            )
        else:
            payload = client.sessions.get_session_status(
                session_ref,
                access_token=access_token,
            )

    code, description, details = _extract_status_fields(payload)
    return {
        "session_ref": session_ref,
        "invoice_ref": invoice_ref or "",
        "status_code": code,
        "status_description": description,
        "status_details": details,
        "ksef_number": _extract_ksef_number(payload),
        "upo_ref": _extract_upo_reference(payload),
        "response": _to_output_payload(payload),
    }


def run_export(
    *,
    profile: str,
    base_url: str,
    date_from: str | None,
    date_to: str | None,
    date_type: str = m.InvoiceQueryDateType.ISSUE.value,
    subject_type: str,
    restrict_to_permanent_storage_hwm_date: bool | None = None,
    only_metadata: bool = False,
    compression: str = "zip",
    poll_interval: float,
    max_attempts: int,
    out: str,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Eksport paczki KSeF do katalogu `--out`.

    Bez `overwrite` istniejący plik docelowy przerywa eksport kodem `IO_ERROR`
    (wcześniej `_metadata.json` był nadpisywany po cichu, a XML-e z poprzedniego
    przebiegu zostawały). Kolizje nazw różniących się wielkością liter są odrzucane
    przed zapisem czegokolwiek.
    """
    access_token = _require_access_token(profile)
    _validate_polling_options(poll_interval, max_attempts)
    from_iso, to_iso = _normalize_date_range(date_from, date_to)
    date_type_enum = _require_invoice_query_date_type(date_type)
    restrict_hwm = restrict_to_permanent_storage_hwm_date
    if date_type_enum is not m.InvoiceQueryDateType.PERMANENTSTORAGE:
        if restrict_hwm is True:
            raise CliError(
                "PermanentStorageHwmDate guard can only be used with PermanentStorage date type.",
                ExitCode.VALIDATION_ERROR,
                "Use --date-type PermanentStorage or remove the HWM guard flag.",
            )
        restrict_hwm = None
    out_dir = Path(out).resolve()
    if out_dir.exists() and not out_dir.is_dir():
        # `--out` wskazujący plik dawał surowy `FileExistsError` (`WinError 183`)
        # z `mkdir`, więc CLI kończyło się `UNEXPECTED`/6 zamiast `IO_ERROR`/8.
        raise CliError(
            f"Output path is not a directory: {out_dir}",
            ExitCode.IO_ERROR,
            "Pass a directory as --out; the export writes _metadata.json and invoice files there.",
        )
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        # Spójnie z `_save_bytes`: każdy błąd systemu plików to `IO_ERROR`, nie
        # nieoczekiwany kod wyjścia z surowym komunikatem systemowym.
        raise CliError(
            f"Cannot create export directory: {out_dir}",
            ExitCode.IO_ERROR,
            "Grant write access to the target directory or choose another --out.",
        ) from exc
    compression_type = _require_cli_compression_type(compression)

    with _create_client_collecting_system_warnings(
        base_url,
        access_token=access_token,
    ) as (client, system_warnings):
        certs = client.security.get_public_key_certificates()
        symmetric_cert = _select_certificate(certs, "SymmetricKeyEncryption")
        encryption = build_encryption_data(
            symmetric_cert.certificate,
            public_key_id=symmetric_cert.public_key_id,
        )
        encryption_info = _require_encryption_info(encryption)
        payload = m.InvoiceExportRequest(
            encryption=encryption_info,
            only_metadata=only_metadata,
            compression_type=compression_type,
            filters=m.InvoiceQueryFilters(
                subject_type=_require_invoice_query_subject_type(subject_type),
                date_range=m.InvoiceQueryDateRange(
                    date_type=date_type_enum,
                    from_=from_iso,
                    to=to_iso,
                    restrict_to_permanent_storage_hwm_date=restrict_hwm,
                ),
            ),
        )
        start = client.invoices.export_invoices(
            payload,
            access_token=access_token,
        )
        reference_number = _extract_reference_number(start)
        if not reference_number:
            raise CliError(
                "Export response does not contain reference number.",
                ExitCode.API_ERROR,
                "Check KSeF response payload.",
            )

        export_status = _wait_for_export_status(
            client=client,
            reference_number=reference_number,
            access_token=access_token,
            poll_interval=poll_interval,
            max_attempts=max_attempts,
        )
        package = _get_value(export_status, "package")
        if package is None:
            raise CliError(
                "Export completed but package metadata is missing.",
                ExitCode.API_ERROR,
                "Check KSeF export status response.",
            )
        if isinstance(package, dict):
            package = m.InvoicePackage.from_dict(package)

        workflow = ExportWorkflow(client.invoices, client.http_client)
        processed = _download_and_process_export_package(workflow, package, encryption)
        is_truncated = bool(getattr(package, "is_truncated", False))
        permanent_storage_hwm_date = getattr(package, "permanent_storage_hwm_date", None) or ""

    if is_truncated:
        # Obcięty eksport (limit po stronie KSeF) wyglądał na kompletny — paczka
        # nie może przejść bez śladu w wyniku, bo użytkownik nie ma z czego wznowić
        # przyrostu (`permanent_storage_hwm_date`).
        system_warnings.append(
            "Export package is truncated (KSeF export limit): it does not contain all invoices "
            f"for the requested range. Continue from permanent_storage_hwm_date="
            f"{permanent_storage_hwm_date or 'unavailable'} using --date-type PermanentStorage."
        )

    _require_distinct_export_file_names(processed.invoice_xml_files)
    metadata_path = out_dir / "_metadata.json"
    invoice_targets = [
        (_safe_child_path(out_dir, file_name), content.encode("utf-8"))
        for file_name, content in processed.invoice_xml_files.items()
    ]
    if not overwrite:
        _require_free_export_targets([metadata_path, *(path for path, _ in invoice_targets)])
    # `_save_bytes` mapuje `OSError` na `IO_ERROR` i pilnuje kolizji nazw plików.
    _save_bytes(metadata_path, _export_metadata_bytes(processed), overwrite=overwrite)
    for file_path, file_bytes in invoice_targets:
        _save_bytes(file_path, file_bytes, overwrite=overwrite)
    files_saved = len(invoice_targets)

    code, description, _ = _extract_status_fields(export_status)
    result = {
        "reference_number": reference_number,
        "status_code": code,
        "status_description": description,
        "metadata_file": str(metadata_path),
        "metadata_count": len(processed.metadata_summaries),
        "xml_files_count": files_saved,
        "only_metadata": only_metadata,
        "compression_type": _export_package_compression_type(package, compression_type),
        "out_dir": str(out_dir),
        "from": from_iso,
        "to": to_iso,
        "date_type": date_type_enum.value,
        "restrict_to_permanent_storage_hwm_date": restrict_hwm,
        "is_truncated": is_truncated,
        "permanent_storage_hwm_date": permanent_storage_hwm_date,
    }
    if system_warnings:
        result["system_warnings"] = list(system_warnings)
    return result


def get_export_status(
    *,
    profile: str,
    base_url: str,
    reference: str,
) -> dict[str, Any]:
    access_token = _require_access_token(profile)
    with create_client(base_url, access_token=access_token) as client:
        payload = client.invoices.get_export_status(reference, access_token=access_token)
    code, description, details = _extract_status_fields(payload)
    return {
        "reference_number": reference,
        "status_code": code,
        "status_description": description,
        "status_details": details,
        "response": _to_output_payload(payload),
    }


def run_health_check(
    *,
    profile: str,
    base_url: str,
    dry_run: bool,
    check_auth: bool,
    check_certs: bool,
) -> dict[str, Any]:
    checks: list[dict[str, str]] = []

    checks.append(
        {
            "name": "base_url",
            "status": "PASS" if bool(base_url.strip()) else "FAIL",
            "message": "Base URL configured" if base_url.strip() else "Missing base URL",
        }
    )

    token_present = bool(get_tokens(profile))
    checks.append(
        {
            "name": "auth",
            "status": "PASS" if token_present else "WARN",
            "message": "Token available" if token_present else "No stored token",
        }
    )
    if check_auth and not token_present:
        raise CliError(
            "Authentication token is required for this health check.",
            ExitCode.AUTH_ERROR,
            "Run `ksef auth login-token` first.",
        )

    if check_certs or dry_run:
        if not token_present:
            if check_certs:
                raise CliError(
                    "Authentication token is required for certificate check.",
                    ExitCode.AUTH_ERROR,
                    "Run `ksef auth login-token` first.",
                )
            checks.append(
                {
                    "name": "certificates",
                    "status": "WARN",
                    "message": "Skipped certificate check because no token is available.",
                }
            )
        else:
            token_for_client = _require_access_token(profile)
            with create_client(base_url, access_token=token_for_client) as client:
                certs = client.security.get_public_key_certificates()
            usages: set[str] = set()
            for cert in certs:
                usages.update(_as_string_list(_get_value(cert, "usage", default=[])))
            required = {"KsefTokenEncryption", "SymmetricKeyEncryption"}
            missing = sorted(required - usages)
            checks.append(
                {
                    "name": "certificates",
                    "status": "PASS" if not missing else "FAIL",
                    "message": "Required certificates available."
                    if not missing
                    else f"Missing: {', '.join(missing)}",
                }
            )
            if check_certs and missing:
                raise CliError(
                    "Required certificates are not available.",
                    ExitCode.API_ERROR,
                    "Check KSeF environment availability and try again.",
                )

    overall = "PASS"
    if any(item["status"] == "FAIL" for item in checks):
        overall = "FAIL"
    elif any(item["status"] == "WARN" for item in checks):
        overall = "WARN"

    return {
        "profile": profile,
        "dry_run": dry_run,
        "overall": overall,
        "checks": checks,
    }


def _raise_iz_validation_error(exc: ValueError) -> NoReturn:
    raise CliError(
        str(exc),
        ExitCode.VALIDATION_ERROR,
        "Check collective identifier arguments and KSeF limits.",
    ) from exc


def _read_ksef_numbers_file(path: Path) -> list[str]:
    if not path.is_file():
        raise CliError(
            f"KSeF numbers file not found: {path}",
            ExitCode.IO_ERROR,
            "Pass an existing file with one KSeF number per line.",
        )
    numbers: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            numbers.append(stripped)
    if not numbers:
        raise CliError(
            "KSeF numbers file is empty.",
            ExitCode.VALIDATION_ERROR,
            "Provide at least one KSeF number per line.",
        )
    return numbers


def generate_collective_identifier(
    *,
    profile: str,
    base_url: str,
    ksef_numbers: list[str],
    from_file: str | None = None,
    max_invoices: int | None = None,
) -> dict[str, Any]:
    numbers = list(ksef_numbers)
    if from_file:
        numbers.extend(_read_ksef_numbers_file(Path(from_file)))
    if not numbers:
        raise CliError(
            "No KSeF numbers provided.",
            ExitCode.VALIDATION_ERROR,
            "Pass --ksef-number and/or --from-file.",
        )
    access_token = _require_access_token(profile)
    try:
        with create_client(base_url, access_token=access_token) as client:
            response = client.collective_identifiers.generate_for_ksef_numbers(
                numbers,
                access_token=access_token,
                max_invoices=max_invoices,
            )
    except ValueError as exc:
        _raise_iz_validation_error(exc)
    return _to_output_payload(response)


def query_collective_identifiers(
    *,
    profile: str,
    base_url: str,
    date_from: str,
    date_to: str,
    collective_identifier_number: str | None = None,
    page_size: int,
    fetch_all: bool,
    continuation_token: str | None = None,
) -> dict[str, Any]:
    access_token = _require_access_token(profile)
    request = m.CollectiveIdentifiersQueryRequest(
        date_created_from=expand_query_date_bound(date_from, end_of_day=False),
        date_created_to=expand_query_date_bound(date_to, end_of_day=True),
        collective_identifier_number=collective_identifier_number,
    )
    try:
        with create_client(base_url, access_token=access_token) as client:
            if fetch_all:
                items = list(
                    client.collective_identifiers.iter_query(
                        request,
                        access_token=access_token,
                        page_size=page_size,
                        continuation_token=continuation_token,
                    )
                )
                return {
                    "count": len(items),
                    "items": [_to_output_payload(item) for item in items],
                    "continuation_token": "",
                }
            response = client.collective_identifiers.query(
                request,
                access_token=access_token,
                page_size=page_size,
                continuation_token=continuation_token,
            )
    except ValueError as exc:
        _raise_iz_validation_error(exc)
    return {
        "count": len(response.collective_identifiers),
        "items": [_to_output_payload(item) for item in response.collective_identifiers],
        "continuation_token": response.continuation_token or "",
    }


def list_collective_identifier_invoices(
    *,
    profile: str,
    base_url: str,
    iz_numbers: list[str],
    page_size: int,
    fetch_all: bool,
    continuation_token: str | None = None,
) -> dict[str, Any]:
    if not iz_numbers:
        raise CliError(
            "No collective identifier provided.",
            ExitCode.VALIDATION_ERROR,
            "Pass --iz at least once.",
        )
    access_token = _require_access_token(profile)
    try:
        with create_client(base_url, access_token=access_token) as client:
            if fetch_all:
                items = list(
                    client.collective_identifiers.iter_invoices(
                        iz_numbers,
                        access_token=access_token,
                        page_size=page_size,
                        continuation_token=continuation_token,
                    )
                )
                return {
                    "count": len(items),
                    "items": [_to_output_payload(item) for item in items],
                    "continuation_token": "",
                }
            response = client.collective_identifiers.list_invoices(
                iz_numbers,
                access_token=access_token,
                page_size=page_size,
                continuation_token=continuation_token,
            )
    except ValueError as exc:
        _raise_iz_validation_error(exc)
    return {
        "count": len(response.invoices),
        "items": [_to_output_payload(item) for item in response.invoices],
        "continuation_token": response.continuation_token or "",
    }


def list_collective_identifiers_by_ksef_number(
    *,
    profile: str,
    base_url: str,
    ksef_number: str,
    page_size: int,
    fetch_all: bool,
    continuation_token: str | None = None,
) -> dict[str, Any]:
    access_token = _require_access_token(profile)
    try:
        with create_client(base_url, access_token=access_token) as client:
            if fetch_all:
                items = list(
                    client.collective_identifiers.iter_by_ksef_number(
                        ksef_number,
                        access_token=access_token,
                        page_size=page_size,
                        continuation_token=continuation_token,
                    )
                )
                return {
                    "count": len(items),
                    "items": [_to_output_payload(item) for item in items],
                    "continuation_token": "",
                }
            response = client.collective_identifiers.list_by_ksef_number(
                ksef_number,
                access_token=access_token,
                page_size=page_size,
                continuation_token=continuation_token,
            )
    except ValueError as exc:
        _raise_iz_validation_error(exc)
    return {
        "count": len(response.collective_identifiers),
        "items": [_to_output_payload(item) for item in response.collective_identifiers],
        "continuation_token": response.continuation_token or "",
    }

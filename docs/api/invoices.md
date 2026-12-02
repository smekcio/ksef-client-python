# Faktury i eksport (`client.invoices`)

> **Token:** wszystkie metody przyjmują `access_token=None`. Gdy go pominiesz,
> używany jest token z `KsefClient`/`AuthenticatedClient` (albo żaden, jeśli klient
> go nie ma). Jawne `access_token=...` ma pierwszeństwo.

## `get_invoice(ksef_number, access_token)`

Endpoint: `GET /invoices/ksef/{ksefNumber}`

Zwraca `InvoiceContent` (tekst XML oraz opcjonalne metadane z nagłówków odpowiedzi).

Metadane (jeśli są zwracane przez API) są pobierane z nagłówków:
- `sha256_base64` ← `x-ms-meta-hash`
- `acquisition_date` ← `x-ms-meta-acquisition-date`
- `permanent_storage_date` ← `x-ms-meta-permanent-storage-date`

## `get_invoice_bytes(ksef_number, access_token)`

Endpoint: `GET /invoices/ksef/{ksefNumber}`

Zwraca `BinaryContent` (bytes oraz te same opcjonalne pola `sha256_base64`, `acquisition_date` i `permanent_storage_date`; wariant `get_invoice_bytes_limited(..., max_bytes=...)` dodatkowo egzekwuje limit rozmiaru odpowiedzi).

## `query_invoice_metadata(request_payload, access_token, page_offset=None, page_size=None, sort_order=None)`

Endpoint: `POST /invoices/query/metadata`

Endpoint służy do wyszukiwania metadanych faktur. `request_payload` musi być instancją
`InvoiceQueryFilters`.

Typowe zastosowanie: synchronizacja historii metadanych i późniejsze pobieranie treści XML po `ksefNumber`.

Uwaga dla `dateRange`:
- maksymalny dozwolony okres to **100 dni w strefie UTC** (fail-fast `ValueError` w SDK);
- jeśli `dateRange.to` nie jest podane, zakres jest liczony do bieżącej chwili UTC;
- jeśli `dateRange.from` / `dateRange.to` jest podane jako ISO date-time bez offsetu (`YYYY-MM-DDTHH:MM[:SS]`),
  SDK normalizuje je do strefy `Europe/Warsaw` i wysyła z jawnie dopisanym offsetem (`+01:00`/`+02:00`).

## `iter_invoice_metadata_pages(request_payload, *, access_token, page_size=100, page_offset=0, max_pages=None, sort_order=None)`

Iterator stron — pobiera kolejne strony, dopóki KSeF deklaruje `hasMore`.

- `page_size` musi mieścić się w **10–250** (kontrakt OpenAPI 2.9.0); wartość jest sprawdzana
  lokalnie, przed pierwszym żądaniem (`ValueError`/`TypeError`).
- `page_offset` to **numer strony** (0 = pierwsza strona), a nie przesunięcie w rekordach:
  przy `page_size=250` kolejne żądania to `pageOffset=0, 1, 2...`. Starsza wersja zwiększała
  `pageOffset` o `page_size`, przez co iterator pobierał strony 0, 250, 500... i po cichu
  pomijał wyniki.
- `max_pages` to opcjonalny bezpiecznik liczby stron.
- Po osiągnięciu limitu **10 000** wyników (`isTruncated`) iterator kończy pracę i emituje
  `ksef_client.pagination.KsefPaginationWarning` — dalsze strony nie zawierają brakujących
  faktur, więc pobieranie ich tylko zużywałoby limit tempa.
- Pusta strona z `hasMore=true` (anomalia serwera) również kończy iterację z ostrzeżeniem,
  zamiast kręcić się w nieskończonej pętli.

```python
from ksef_client.models import InvoiceQuerySubjectType, InvoiceQueryDateType

for page in client.invoices.iter_invoice_metadata_pages(
    filters,
    access_token=access_token,
    page_size=250,
):
    print(len(page.invoices), page.has_more)
```

## `iter_invoice_metadata(request_payload, *, access_token, ...)`

To samo co powyżej, ale zwraca pojedyncze `InvoiceMetadata` zamiast stron. Parametry są
identyczne.

```python
for invoice in client.invoices.iter_invoice_metadata(filters, access_token=access_token):
    print(invoice.ksef_number, invoice.issue_date)
```

## `iter_invoice_metadata_by_date_range(*, subject_type, date_type, date_from, date_to=None, access_token, ...)`

Skrót dla najczęstszego przypadku: buduje `InvoiceQueryFilters` z zakresu dat (te same zasady
normalizacji i limitu 100 dni co `query_invoice_metadata_by_date_range`) i iteruje po całym
wyniku.

```python
for invoice in client.invoices.iter_invoice_metadata_by_date_range(
    subject_type=InvoiceQuerySubjectType.SUBJECT1,
    date_type=InvoiceQueryDateType.ISSUE,
    date_from="2026-01-01T00:00:00Z",
    date_to="2026-01-31T23:59:59Z",
    access_token=access_token,
):
    ...
```

Wersje asynchroniczne (`AsyncInvoicesClient`) mają te same nazwy i zwracają `AsyncIterator`.
Wszystkie trzy metody są **addytywne** — dotychczasowe `query_invoice_metadata*` działają bez zmian.

## `export_invoices(request_payload, access_token)`

Endpoint: `POST /invoices/exports`

Startuje eksport asynchroniczny (zwykle `201 Created`, czasem `202 Accepted`). Odpowiedź zawiera `referenceNumber`.

`request_payload` musi być instancją `InvoiceExportRequest`.

Wymagane minimum w modelu:
- `encryption.encryptedSymmetricKey`
- `encryption.initializationVector`
- `filters` (np. `subjectType` + `dateRange`)

Opcjonalnie:
- `onlyMetadata=True` – eksport zwraca wyłącznie `_metadata.json` bez XML faktur.
- `compressionType=CompressionType.TARGZ` – eksport zwraca paczkę TarGz zamiast domyślnego ZIP.

Uwaga dla `filters.dateRange`:
- maksymalny dozwolony okres to **100 dni w strefie UTC** (ten sam fail-fast co przy `query_invoice_metadata`);
- ISO date-time bez offsetu jest normalizowany do `Europe/Warsaw` przed wysyłką requestu.

## `get_export_status(reference_number, access_token)`

Endpoint: `GET /invoices/exports/{referenceNumber}`

Zwraca status eksportu. Po zakończeniu w polu `package` dostępne są `parts` – lista części paczki (URL + metadane)
oraz `package.compressionType` (`Zip` albo `TarGz`). Workflow eksportu rozpakowuje paczkę według tego pola.

## `download_export_part(url)`

Pobiera pojedynczą część paczki eksportu z pre-signed URL.

Ważne:
- nie jest to endpoint KSeF wymagający tokena,
- wywołanie jest wykonywane z `skip_auth=True` (nagłówek `Authorization` nie jest przesyłany).

## `download_package_part(url)`

Alias funkcjonalny dla `download_export_part(url)` (pobranie partu z pre-signed URL bez tokena).

## `download_export_part_with_hash(url)`

Jak wyżej, ale dodatkowo zwraca `BinaryContent` z hashem z `x-ms-meta-hash` (jeśli był).


Zalecane API kompletnego pobierania: [paginacja z kursorami i checkpoint SQLite](../reliable-pagination.md).

`search_invoice_metadata_range(filters, context_key=..., window_days=100, ...)`
obsługuje także zakresy wieloletnie i jeden checkpoint dla wszystkich okien.
W sync zwraca `InvoiceMetadataRangeSearch`, w async `AsyncInvoiceMetadataRangeSearch`.
[Szczegóły zakresów](../invoice-range-search.md) i [budżety limitów HTTP](../rate-budgets.md).

# KSeF Python CLI (`ksef`)

Ten dokument opisuje aktualne CLI 1:1 wobec implementacji w `src/ksef_client/cli`.

## Cel

CLI ma skracac droge od instalacji do pierwszej realnej operacji KSeF:
`init -> auth -> invoice/send/upo`.

CLI wysyla domyslnie naglowek `X-Error-Format: problem-details`, dzieki czemu bledy `400` i `429`
sa renderowane z bogatszymi hintami, jesli KSeF zwroci `application/problem+json`.

## Co jest zaimplementowane

- onboarding i profile:
  - `init`
  - `profile list/show/use/create/set/delete`
- auth:
  - `auth login-token`
  - `auth login-xades`
  - `auth status`
  - `auth refresh`
  - `auth revoke-self-token`
  - `auth logout`
- diagnostyka:
  - `health check`
  - `health permissions`
- latarnia:
  - `lighthouse status`
  - `lighthouse messages`
- faktury, IZ i UPO:
  - `invoice list`, `invoice download`
  - `iz generate`, `iz query`, `iz invoices`, `iz by-ksef`
  - `send online`, `send batch`, `send status`
  - `session list/show/status/export/import/drop`
  - `session online open/send/close`
  - `session batch open/upload/close/report`
  - `upo get`, `upo wait`
  - [wysyłka po własnym ID](../workflows/cli-operations.md#wysyłka-online-po-własnym-id) przez `send online --local-id` i `online enqueue/run/status/upo/bundle/retry-unsubmitted/retry-cancelled`
- archiwum faktur zakupowych:
  - [`archive sync/status/next/ack/retry`](../workflows/cli-operations.md#odbiór-faktur-zakupowych)
- eksport:
  - `export run`, `export status`
- output:
  - human
  - `--json` (stabilny envelope)

## Szybki start (2-3 minuty)

1. Instalacja:

```bash
pip install -e .[cli]
```

2. Inicjalizacja profilu:

```bash
ksef init --non-interactive --name demo --env DEMO --context-type nip --context-value <NIP> --set-active
```

3. Logowanie tokenem + szybka weryfikacja sesji:

```bash
ksef auth login-token
ksef auth status
ksef profile show
```

4. Pierwsze operacje:

```bash
ksef invoice list --from 2026-01-01 --to 2026-01-31
ksef send online --invoice ./fa.xml --wait-upo --save-upo ./out/upo-online.xml
ksef send online --invoice ./fa.xml --save-session online-demo
ksef session show --id online-demo
ksef invoice download --ksef-number <KSEF_NUMBER> --out ./out/
```

5. Manualny flow resumable:

```bash
ksef session online open --id online-demo
ksef session online send --id online-demo --invoice ./fa.xml --wait-status
ksef session online close --id online-demo
```

## Troubleshooting

Bazowa instalacja `pip install -e .` albo `pip install ksef-client` nie instaluje zależności CLI.
W takim przypadku uruchomienie `ksef` kończy się kontrolowanym komunikatem:

```text
Install CLI dependencies with: pip install "ksef-client[cli]"
```

To zachowanie jest poprawne. Aby korzystać z CLI, doinstaluj extra `cli`.

## Drzewo komend

```text
ksef
  init
  profile
    list
    show
    use
    create
    set
    delete
  auth
    login-token
    login-xades
    status
    refresh
    logout
  health
    check
  lighthouse
    status
    messages
  invoice
    list
    download
    validate
    render
  send
    online
    batch
    status
  session
    list
    show
    status
    export
    import
    drop
    online
      open
      send
      close
    batch
      open
      upload
      close
  upo
    render
    get
    wait
  export
    run
    status
```

## Opcje globalne

```text
Usage: ksef [OPTIONS] COMMAND [ARGS]...

Options:
  --profile TEXT
  --json
  -v, --verbose
  --no-color
  --version
  --help
```

Opcje globalne podaje się **przed** nazwą komendy: `ksef --json invoice list` działa,
a `ksef invoice list --json` kończy się błędem `No such option: --json`. Dotyczy to także
`--profile`, `-v/--verbose` i `--no-color`.

Zachowanie profilu:
- gdy podasz `--profile`, CLI uzywa tej nazwy,
- gdy podasz nieistniejacy `--profile`, CLI zwraca blad walidacji (exit code `2`),
- gdy nie podasz, CLI bierze `active_profile` z configu,
- gdy brak `active_profile`, komendy biznesowe zwracaja blad konfiguracji (exit code `6`).
- gdy nie podasz `--base-url`, CLI bierze kolejno: CLI option -> `KSEF_BASE_URL` -> `profile.base_url` -> DEMO.

Brak aktywnego profilu:
- komendy `auth`, `health`, `invoice`, `send`, `upo`, `export` wymagaja aktywnego profilu,
- komendy `session ...` rowniez wymagaja aktywnego profilu,
- komendy `lighthouse ...` dzialaja bez profilu (publiczne API Latarni),
- jesli profil nie jest ustawiony, CLI zwraca czytelny blad z podpowiedzia:
  - `ksef init --set-active`
  - `ksef profile use --name <name>`
  - albo uruchomienie komendy z opcją globalną przed nazwą komendy:
    `ksef --profile <name> <komenda>`.
- komendy onboardingu (`init`, `profile ...`) dzialaja bez aktywnego profilu.

Srodowiska i `base_url` (aby uniknac przypadkowego DEMO):
- `ksef init --env DEMO` ustawia `https://api-demo.ksef.mf.gov.pl`,
- `ksef init --env TEST` ustawia `https://api-test.ksef.mf.gov.pl`,
- `ksef init --env PROD` ustawia `https://api.ksef.mf.gov.pl`.
- `--base-url` ma najwyzszy priorytet i nadpisuje `--env`.
- po zmianie profilu/srodowiska uruchom:
  - `ksef profile show`
  - `ksef auth status`

## Komendy onboarding/profile

## `ksef init`

- tryb interaktywny (domyslnie): CLI pyta o brakujace dane,
- tryb nieinteraktywny: `--non-interactive` + komplet danych,
- `--set-active` ustawia profil jako aktywny.

```text
Usage: ksef init [OPTIONS]

Options:
  --name TEXT
  --env TEXT
  --base-url TEXT
  --context-type TEXT
  --context-value TEXT
  --non-interactive
  --set-active
```

## `ksef profile create`

```text
Usage: ksef profile create [OPTIONS]

Options:
  --name TEXT                 [required]
  --env TEXT
  --base-url TEXT
  --context-type TEXT         [default: nip]
  --context-value TEXT        [required]
  --set-active
```

Uwagi:
- podaj `--env` albo `--base-url` (gdy oba puste, fallback to DEMO),
- `profile set --key env --value TEST` automatycznie przestawia tez `base_url`.

## `ksef profile show`

```text
Usage: ksef profile show [OPTIONS]

Options:
  --name TEXT
```

Uwagi:
- bez `--name` komenda bierze aktywny profil,
- gdy brak aktywnego profilu i brak `--name`, CLI zwraca blad konfiguracji (exit code `6`).

## `ksef profile set`

```text
Usage: ksef profile set [OPTIONS]

Options:
  --name TEXT                                 [required]
  --key [env|base_url|context_type|context_value] [required]
  --value TEXT                                [required]
```

## Komendy auth

## `ksef auth login-token`

```text
Usage: ksef auth login-token [OPTIONS]

Options:
  --ksef-token TEXT
  --context-type TEXT
  --context-value TEXT
  --base-url TEXT
  --poll-interval FLOAT     [default: 2.0]
  --max-attempts INTEGER    [default: 90]
  --save/--no-save          [default: save]
```

Zrodlo tokenu:
- `--ksef-token` ma najwyzszy priorytet,
- gdy `--ksef-token` nie jest podany, CLI czyta `KSEF_TOKEN`.
- gdy `--ksef-token` nie jest podany i brak `KSEF_TOKEN`, CLI pyta o token ukrytym promptem (tryb interaktywny).
- podanie sekretu bezposrednio w `--ksef-token <wartosc>` powoduje ostrzezenie runtime (bez ujawniania sekretu).

Fallback kontekstu:
- `context_type` i `context_value` sa brane kolejno z: CLI option -> env (`KSEF_CONTEXT_*`) -> aktywny profil.

## `ksef auth login-xades`

```text
Usage: ksef auth login-xades [OPTIONS]

Options:
  --pkcs12-path TEXT
  --pkcs12-password TEXT
  --cert-pem TEXT
  --key-pem TEXT
  --key-password TEXT
  --context-type TEXT
  --context-value TEXT
  --base-url TEXT
  --subject-identifier-type TEXT [default: certificateSubject]
  --poll-interval FLOAT          [default: 2.0]
  --max-attempts INTEGER         [default: 90]
  --save/--no-save               [default: save]
```

Walidacja:
- uzyj dokladnie jednego zrodla certyfikatu:
  - `--pkcs12-path`, albo
  - para `--cert-pem` + `--key-pem`.
- gdy hasla (`--pkcs12-password`, `--key-password`) nie sa podane, CLI moze zapytac o nie ukrytym promptem (tryb interaktywny; puste wejscie = brak hasla).
- podanie hasla bezposrednio w opcji (`--pkcs12-password <wartosc>`, `--key-password <wartosc>`) powoduje ostrzezenie runtime (bez ujawniania sekretu).

Fallback kontekstu:
- `context_type` i `context_value` sa brane kolejno z: CLI option -> env (`KSEF_CONTEXT_*`) -> aktywny profil.

## `ksef auth refresh`

```text
Usage: ksef auth refresh [OPTIONS]

Options:
  --base-url TEXT
  --save/--no-save          [default: save]
```

Kiedy uzywac:
- gdy access token wygasl, a refresh token jest nadal wazny,
- gdy chcesz odswiezyc token bez ponownego pelnego logowania.

Uwagi:
- komenda wymaga zapisanych tokenow dla wybranego profilu,
- `--save` aktualizuje zapisany access token.

## `ksef auth logout`

```text
Usage: ksef auth logout [OPTIONS]
```

Kiedy uzywac:
- gdy chcesz usunac lokalnie zapisane tokeny dla biezacego profilu,
- przed przelaczeniem konta lub kontekstu autoryzacji.

## `ksef auth revoke-self-token`

```text
Usage: ksef auth revoke-self-token [OPTIONS]
```

Kiedy uzywac:
- gdy chcesz uniewaznic token KSeF, ktorym wykonano `auth login-token`,
- gdy po uniewaznieniu chcesz od razu wyczyscic lokalnie zapisane `accessToken` i `refreshToken`.

Uwagi:
- komenda wymaga sesji zalogowanej przez `auth login-token`,
- numer referencyjny tokenu jest pobierany z cache zapisanego podczas logowania.

## `ksef health check`

```text
Usage: ksef health check [OPTIONS]

Options:
  --dry-run
  --check-auth
  --check-certs
  --base-url TEXT
```

Uwagi:
- `overall: FAIL` (ktokolwiek z checkow ma status `FAIL`) konczy sie kodem wyjscia `5`
  (`API_ERROR`) i `ok: false` — skrypt moze odroznic srodowisko gotowe od zepsutego.
  Wczesniej `--dry-run` raportowalo `FAIL` z kodem `0`.
- `overall: WARN` (np. brak tokenu, plaintext-fallback) nadal konczy sie kodem `0` — ostrzezenie
  nie blokuje pracy.
- `--check-auth` bez zapisanego tokenu daje `4` (`AUTH_ERROR`), `--check-certs` bez wymaganych
  certyfikatow — `5` (`API_ERROR`).

## `ksef health permissions`

Po zalogowaniu możesz odczytać uprawnienia, które KSeF zwraca dla Ciebie w kontekście wybranego profilu.

```bash
ksef --profile firma health permissions
ksef --profile firma --json health permissions
```

Każdy wiersz to osobne nadanie. Przy nim zobaczysz kod uprawnienia (np. `InvoiceRead`),
stan (`Active` lub `Inactive`), możliwość delegowania i identyfikatory zwrócone przez API.
`Grantor` oznacza kontekst nadający uprawnienie, `Authorized` podmiot uprawniony, a
`Target` podmiot docelowy. Dwa nadania o tym samym kodzie mogą dotyczyć różnych podmiotów.
Wynik opisuje nadania. KSeF rozstrzyga dostęp do konkretnej faktury przy wykonywaniu operacji.

Uprawnienia właścicielskie są pokazane osobno. W JSON-ie `data.ownerPermissions`
zawiera unikalne kody w kolejności pierwszej zgłoszonej listy. Jeżeli kolejne strony
podają sprzeczne listy uprawnień właścicielskich, CLI zwraca błąd i można ponowić
całe zapytanie. Wartość `[]` oznacza, że KSeF zwrócił
pustą listę, a `null`, że na żadnej stronie nie podał tej informacji.
`data.permissions` zawiera nadania z ich technicznymi identyfikatorami.

Polecenie pobiera po 100 nadań na stronę. Domyślny limit to 100 stron.
Aby go zwiększyć, użyj np. `ksef --profile firma health permissions --max-pages 200`.
Kompletna pusta lista kończy się kodem `0`. Odmowa dostępu daje kod `3`,
limit zapytań KSeF kod `4`, a przerwana paginacja kod `5`. W razie błędu cały raport
jest pomijany. [Opis metody SDK](../api/permissions.md#list_personal_grants)

### Sprawdzenie uprawnienia do operacji

```bash
ksef --profile firma health permissions --for send-online
ksef --profile firma --json health permissions --for download-purchases
```

`send-online` sprawdza nadanie `InvoiceWrite` dla zwykłej faktury sprzedażowej FA(3).
`download-purchases` sprawdza `InvoiceRead` dla faktur zakupowych bieżącego podmiotu
(`Subject2`). Obie diagnozy są tylko do odczytu.

| `data.status` | Kod wyjścia | Znaczenie |
| --- | --- | --- |
| `grant_found` | 0 | KSeF wykazał właściwe nadanie właścicielskie albo aktywne nadanie osobiste dla tego kontekstu. |
| `grant_not_found` | 3 | W pełnej odpowiedzi z informacją o uprawnieniach właścicielskich brak pasującego aktywnego nadania. |
| `indeterminate` | 3 | Dane nie pozwalają ustalić wyniku. Przyczynę podaje `data.reason`. |

W trybie `--for` każda ukończona diagnoza zawiera `data`. Dla dwóch ostatnich stanów
`ok` ma wartość `false`. Błąd pobierania uprawnień zachowuje zwykłe mapowanie błędów
i zwraca `data: null`. Przed nadaniem dodatkowych praw sprawdź profil, kontekst i zakres tokena.
`tokenScopeChecked: false` oznacza, że wynik opisuje nadanie. KSeF rozstrzyga dostęp
konkretnego tokena w chwili operacji. [Metoda SDK i zasady oceny](../api/permissions.md#check_operation)

## `ksef lighthouse status`

```text
Usage: ksef lighthouse status [OPTIONS]

Options:
  --base-url TEXT
```

Uwagi:
- komenda korzysta z publicznego API Latarni (bez tokenu dostepowego),
- domyslnie base URL Latarni mapowany jest z profilu KSeF (`TEST`/`DEMO` -> latarnia TEST, `PROD` -> latarnia PROD),
- gdy brak profilu i brak override (`--base-url`/`KSEF_LIGHTHOUSE_BASE_URL`), uzywana jest domyslnie **latarnia test**: `https://api-latarnia-test.ksef.mf.gov.pl`,
- `--base-url` lub `KSEF_LIGHTHOUSE_BASE_URL` pozwala nadpisac endpoint Latarni,
- profil z nieznanym `base_url` (spoza TEST/DEMO/PRD) daje `CONFIG_ERROR` z podpowiedzia, zeby podac
  `--base-url`/`KSEF_LIGHTHOUSE_BASE_URL` — wczesniej CLI po cichu pokazywalo statusy latarni TEST.

## `ksef lighthouse messages`

```text
Usage: ksef lighthouse messages [OPTIONS]

Options:
  --base-url TEXT
```

## invoice / send / upo / export

## `ksef iz generate`

```text
Usage: ksef iz generate [OPTIONS]

Options:
  --ksef-number TEXT    Repeatable KSeF number.
  --from-file PATH      One KSeF number per line.
  --max-invoices INTEGER  Effective context limit for one identifier (2-5000).
  --base-url TEXT
```

`generate` wymaga co najmniej dwóch numerów KSeF (OpenAPI `minItems: 2`).
`--max-invoices` pozwala przekazać efektywny limit z `/limits/context` i uzyskać fail-fast.

## `ksef iz query`

```text
Usage: ksef iz query [OPTIONS]

Options:
  --from TEXT           Created-from date (YYYY-MM-DD).  [required]
  --to TEXT             Created-to date (YYYY-MM-DD).  [required]
  --iz TEXT             Filter by collective identifier number.
  --page-size INTEGER   [default: 10, min: 10, max: 200]
  --all                 Follow continuation tokens.
  --continuation-token TEXT  Resume from a previous response token.
  --base-url TEXT
```

Zakres `--from/--to` nie moze przekraczac 100 dni.

## `ksef iz invoices`

```text
Usage: ksef iz invoices [OPTIONS]

Options:
  --iz TEXT             Collective identifier (repeatable, max 10).
  --page-size INTEGER   [default: 10, min: 10, max: 500]
  --all                 Follow continuation tokens.
  --continuation-token TEXT  Resume from a previous response token.
  --base-url TEXT
```

Jedno żądanie `POST /collective-identifiers/invoices` dla wszystkich `--iz`.

## `ksef iz by-ksef`

```text
Usage: ksef iz by-ksef [OPTIONS]

Options:
  --ksef-number TEXT    [required]
  --page-size INTEGER   [default: 10, min: 10, max: 200]
  --all                 Follow continuation tokens.
  --continuation-token TEXT  Resume from a previous response token.
  --base-url TEXT
```

## `ksef invoice validate`

Sprawdź gotowy plik XML przed wysyłką. Polecenie działa lokalnie bez konta i profilu.

```sh
pip install "ksef-client[cli,fa3]"
ksef invoice validate faktura.xml
ksef --json invoice validate faktura.xml
```

Raport wskazuje pole, dostępny numer wiersza, kod problemu i podpowiedź.
W JSON obiekt `data` odpowiada dokładnie `validate_invoice_xml(...).to_dict()`,
także gdy faktura ma błędy. Kod wyjścia 0 oznacza poprawny dokument, 2 błąd walidacji,
6 brak zależności, a 8 problem z odczytem pliku.
[Zakres walidacji SDK](../fa3-sdk.md#sprawdzenie-gotowego-pliku-fa3).

## `ksef invoice render`

Renderuje lokalny XML FA(3) do nowego pliku PDF w istniejącym katalogu. Domyślny renderer `mf`
wymaga Node.js 22 lub nowszego. `--renderer local` korzysta z dodatku `ksef-client[pdf]`.

```bash
ksef invoice render faktura.xml --out podglad.pdf
ksef invoice render faktura.xml --ksef-number NUMER --env TEST --out faktura.pdf
ksef --profile firma invoice render faktura.xml --offline --cert-pem cert.pem --key-pem key.pem --out offline.pdf
```

| Opcja | Znaczenie |
| --- | --- |
| `--out` | Wymagana ścieżka nowego pliku PDF. |
| `--renderer` | `mf` lub `local`, domyślnie `mf`. |
| `--ksef-number` | Przydzielony numer KSeF, z którym MF umieszcza jeden QR. |
| `--env` | `TEST`, `DEMO` lub `PROD`. Bez tej opcji QR korzysta ze środowiska profilu. |
| `--offline` | Dwa QR przed nadaniem numeru, z kontekstem wybranego profilu. |
| `--cert-pem`, `--key-pem` | Para certyfikatu KSeF i klucza do wariantu offline. |
| `--pkcs12-path` | Certyfikat i klucz offline w PKCS#12. |
| `--key-password` | Hasło PEM lub PKCS#12, również przez `KSEF_PDF_KEY_PASSWORD`. |

`--ksef-number` i `--offline` wymagają renderera MF i są wzajemnie wykluczające.
Podgląd bez QR działa bez profilu i logowania. QR online wymaga `--env` albo profilu.
QR offline wymaga profilu z kontekstem oraz jednego źródła certyfikatu.
Hasło należy przekazać jawnie lub przez zmienną środowiskową. Komenda nie wyświetla promptu hasła.

## `ksef upo render`

```bash
ksef upo render upo.xml --out upo.pdf
```

Renderuje indywidualne lub zbiorcze UPO 4.2/4.3 z lokalnego pliku. Node.js 22 lub nowszy jest
wymagany. Polecenie działa bez profilu i logowania i zapisuje nowy plik w istniejącym katalogu.
Źródłowy XML możesz wcześniej pobrać poleceniem `upo get` lub odczytać z kolejki `online upo`.
[API Pythona, limity i błędy renderowania](../invoice-bundle-pdf.md)

## `ksef invoice list`

```text
Usage: ksef invoice list [OPTIONS]

Options:
  --from TEXT
  --to TEXT
  --subject-type TEXT
  --date-type TEXT          [default: Issue]
  --page-size INTEGER       [default: 10, min: 10, max: 250]
  --page-offset INTEGER     [default: 0]
  --sort-order [Asc|Desc]   [default: Desc]
  --base-url TEXT
```

Uwagi:
- `--page-offset` to **numer strony** (0 = pierwsza), a nie przesunięcie w rekordach; `--page-size`
  określa wyłącznie długość strony,
- bez `--subject-type` CLI agreguje wyniki dla wszystkich typów (`Subject1`, `Subject2`, `Subject3`, `SubjectAuthorized`),
- podanie `--subject-type` zachowuje poprzednie, jawne filtrowanie do jednego kontekstu podmiotu.
- zakres `--from/--to` nie moze przekraczac 100 dni.

Kontrakt `data` dla `ksef --json invoice list`:
- `count`: liczba rekordow w biezacej stronie po filtracji,
- `from`, `to`: efektywny zakres dat wykorzystany w zapytaniu,
- `items`: lista rekordow faktur,
- `has_more`: czy API sygnalizuje kolejne dane do pobrania,
- `is_truncated`: czy API zwrocilo odpowiedz obcieta po stronie serwera,
- `permanent_storage_hwm_date`: znacznik HWM z API (dla synchronizacji przyrostowej); pusty string, gdy API go nie zwrocilo,
- `continuation_token`: pole kompatybilnosciowe; CLI nie generuje sztucznej wartosci i podstawia pusty string, gdy API nie zwrocilo tokenu.

## `ksef invoice download`

```text
Usage: ksef invoice download [OPTIONS]

Options:
  --ksef-number TEXT   [required]
  --out TEXT           [required]
  --as TEXT            [default: xml]
  --overwrite
  --base-url TEXT
```

Uwagi:
- `--out` moze wskazywac plik albo katalog,
- sciezka bez rozszerzenia jest traktowana jako plik (np. `./out/invoice`),
- w odpowiedzi komendy zwracane sa takze pola `sha256_base64`, `acquisition_date` oraz `permanent_storage_date` (z naglowkow `x-ms-meta-*`, pusty ciag znakow gdy brak naglowka).

## `ksef send online`

```text
Usage: ksef send online [OPTIONS]

Options:
  --invoice TEXT            [required]
  --system-code TEXT        [default: FA (3)]
  --schema-version TEXT     [default: 1-0E]
  --form-value TEXT         [default: FA]
  --upo-v43
  --wait-status
  --wait-upo
  --poll-interval FLOAT     [default: 2.0]
  --max-attempts INTEGER    [default: 60]
  --save-upo TEXT
  --save-session TEXT
  --save-upo-overwrite
  --base-url TEXT
  --local-id TEXT
  --state-dir PATH
```

Uwagi:
- `--save-upo` wymaga `--wait-upo`.
- `--save-upo` bez rozszerzenia jest traktowane jako sciezka pliku.
- `--save-session <id>` zapisuje lokalny checkpoint resumable sesji pod wskazanym identyfikatorem.
- Przy udanym zakonczeniu komenda nadal zamyka sesje; checkpoint sluzy glownie do inspekcji
  oraz odzyskania flow po przerwaniu lub bledzie po zapisaniu checkpointu.
- `--save-upo-overwrite` pozwala nadpisac istniejacy plik UPO wskazany przez `--save-upo`.
- `--local-id FV-123 --state-dir ./private` wiąże XML z własnym ID. Po restarcie odczytasz wynik przez `ksef online status`, wznowisz operację przez `ksef online run` i zapiszesz indywidualne UPO przez `ksef online upo`. [Przykłady i konfiguracja klucza](../workflows/cli-operations.md#wysyłka-online-po-własnym-id)
- `ksef online bundle --id FV-123 --state-dir ./private --out FV-123.zip` zapisuje lokalny pakiet XML, PDF, metadanych i dostępnego UPO. Domyślny renderer wymaga `ksef-client[cli,pdf]`. Opcja `--pdf-renderer mf` wymaga Node.js i tworzy manifest v2 oraz dostępne `upo.pdf`. [Zawartość ZIP i status UPO](../workflows/cli-operations.md#lokalny-pakiet-faktury-i-upo)
- Dla `FA_RR (1)` z `--schema-version 1-1E` uzyj `--form-value FA_RR`.

## `ksef send batch`

```text
Usage: ksef send batch [OPTIONS]

Options:
  --zip TEXT
  --tar-gz TEXT
  --dir TEXT
  --archive-format TEXT    [default: zip]
  --system-code TEXT        [default: FA (3)]
  --schema-version TEXT     [default: 1-0E]
  --form-value TEXT         [default: FA]
  --parallelism INTEGER     [default: 4]
  --upo-v43
  --wait-status
  --wait-upo
  --poll-interval FLOAT     [default: 2.0]
  --max-attempts INTEGER    [default: 120]
  --save-upo TEXT
  --save-session TEXT
  --save-upo-overwrite
  --base-url TEXT
```

Walidacja:
- dokladnie jedno z `--zip`, `--tar-gz` albo `--dir`.
- `--archive-format zip|targz` dotyczy budowania paczki z `--dir`; gotowy `--tar-gz`
  automatycznie uzywa kompresji `TarGz`.
- `--save-session <id>` zapisuje lokalny checkpoint resumable sesji pod wskazanym identyfikatorem.
- Przy udanym zakonczeniu komenda nadal zamyka sesje; checkpoint sluzy glownie do inspekcji
  oraz odzyskania flow po przerwaniu lub bledzie po zapisaniu checkpointu.
- `--save-upo-overwrite` pozwala nadpisac istniejacy plik UPO wskazany przez `--save-upo`.
- Dla `FA_RR (1)` z `--schema-version 1-1E` uzyj `--form-value FA_RR`.

## Resumable sessions

CLI utrzymuje osobny checkpoint workflow dla wznowien po restarcie procesu. To cos wiecej niz
lekki `OnlineSessionState` / `BatchSessionState` z SDK:
- checkpoint online przechowuje `id`, `profile`, `base_url`, `stage`, `session_state`,
  `last_invoice_ref`, `sent_invoice_refs`,
- checkpoint batch przechowuje `id`, `profile`, `base_url`, `stage`, `session_state`,
  `payload_source`, `uploaded_ordinals`, `last_upo_ref`.

Wazne granice odpowiedzialnosci:
- checkpoint nie przechowuje tokenow,
- checkpoint batch nie embeduje ZIP-a ani XML-i,
- resume batch wymaga zachowania tego samego ZIP-a albo tego samego katalogu zrodlowego.

Przy wygaslym tokenie najpierw odswiez sesje:

```bash
ksef auth refresh
```

albo zaloguj sie ponownie, a dopiero potem wykonaj `ksef session ...`.

## `ksef session list`

```text
Usage: ksef session list
```

Zwraca checkpointy zapisane dla aktywnego profilu.

## `ksef session show`

```text
Usage: ksef session show [OPTIONS]

Options:
  --id TEXT                 [required]
  --show-secrets
```

Pokazuje skrot i pelny JSON checkpointu. Material klucza sesji
(`session_state.symmetric_key_base64` oraz `session_state.iv_base64`) jest domyslnie
redagowany do `<redacted>` — te wartosci nie musza trafiac do terminala, logow CI ani zrzutow
ekranu. `--show-secrets` oddaje pelny zapis (klucz i IV sa tez w pliku checkpointu, patrz
`session export`).

W sesji paczki `session show` ukrywa nazwy plików i ich skróty w polu `invoice_manifest`, a także podpisane adresy i nagłówki wysyłki części. Numery części i metody HTTP pozostają widoczne. Opcja `--show-secrets` pokazuje pełny zapis. Wynik poszczególnych faktur odczytasz przez `session batch report`.

## `ksef session status`

```text
Usage: ksef session status [OPTIONS]

Options:
  --id TEXT                 [required]
  --invoice-ref TEXT
  --base-url TEXT
```

Uwagi:
- bez `--invoice-ref` CLI pobiera status sesji,
- z `--invoice-ref` CLI pobiera status konkretnej faktury w sesji online.

## `ksef session export`

```text
Usage: ksef session export [OPTIONS]

Options:
  --id TEXT                 [required]
  --out TEXT                [required]
```

Eksportuje checkpoint do wskazanego pliku JSON albo katalogu.

## `ksef session import`

```text
Usage: ksef session import [OPTIONS]

Options:
  --in TEXT                 [required]
  --id TEXT
  --base-url TEXT
```

Uwagi:
- importowany checkpoint musi nalezec do wybranego profilu,
- `--id` pozwala nadpisac identyfikator podczas importu.

## `ksef session drop`

```text
Usage: ksef session drop --id TEXT
```

Usuwa lokalny checkpoint. Nie wykonuje zadnych operacji na sesji po stronie KSeF.

## `ksef session online open`

```text
Usage: ksef session online open [OPTIONS]

Options:
  --id TEXT                 [required]
  --system-code TEXT        [default: FA (3)]
  --schema-version TEXT     [default: 1-0E]
  --form-value TEXT         [default: FA]
  --upo-v43
  --base-url TEXT
```

Otwiera sesje online i zapisuje checkpoint w stanie `opened`.

## `ksef session online send`

```text
Usage: ksef session online send [OPTIONS]

Options:
  --id TEXT                 [required]
  --invoice TEXT            [required]
  --wait-status
  --wait-upo
  --poll-interval FLOAT     [default: 2.0]
  --max-attempts INTEGER    [default: 60]
  --save-upo TEXT
  --save-upo-overwrite
  --base-url TEXT
```

Uwagi:
- komenda wznawia sesje z checkpointu i wysyla kolejna fakture,
- po sukcesie aktualizuje `last_invoice_ref` i `sent_invoice_refs`,
- `--save-upo` wymaga `--wait-upo`.

## `ksef session online close`

```text
Usage: ksef session online close [OPTIONS]

Options:
  --id TEXT                 [required]
  --base-url TEXT
```

Zamyka sesje online i aktualizuje checkpoint do stanu `closed`.

## `ksef session batch open`

```text
Usage: ksef session batch open [OPTIONS]

Options:
  --id TEXT                 [required]
  --zip TEXT
  --dir TEXT
  --system-code TEXT        [default: FA (3)]
  --schema-version TEXT     [default: 1-0E]
  --form-value TEXT         [default: FA]
  --upo-v43
  --base-url TEXT
```

Walidacja:
- dokladnie jedno z `--zip` albo `--dir`.

Komenda otwiera sesje batch i zapisuje checkpoint z deskryptorem `payload_source`.

## `ksef session batch upload`

```text
Usage: ksef session batch upload [OPTIONS]

Options:
  --id TEXT                 [required]
  --parallelism INTEGER     [default: 4]
  --base-url TEXT
```

Uwagi:
- CLI odtwarza ZIP z `payload_source`,
- weryfikuje, czy hash i rozmiar zrodla nie zmienily sie od czasu utworzenia checkpointu,
- wznawia upload tylko brakujacych partow, pomijajac `uploaded_ordinals`.

## `ksef session batch close`

```text
Usage: ksef session batch close [OPTIONS]

Options:
  --id TEXT                 [required]
  --wait-status
  --wait-upo
  --poll-interval FLOAT     [default: 2.0]
  --max-attempts INTEGER    [default: 120]
  --save-upo TEXT
  --save-upo-overwrite
  --base-url TEXT
```

Uwagi:
- komenda zamyka sesje batch bez potrzeby ponownego ladowania ZIP-a,
- `--wait-status` i `--wait-upo` dzialaja analogicznie do `send batch`,
- po odczycie statusu CLI zapisuje `last_upo_ref` w checkpointcie.

## `ksef session batch report`

```sh
ksef --json session batch report --id batch-demo
```

Użyj ID z `send batch --save-session` lub `session batch open`. Pole `complete` wskazuje, czy KSeF rozstrzygnął los wszystkich faktur. Parametry `--page-size` i `--max-pages` ograniczają stronicowanie jednego odczytu. [Opis wyników i możliwych działań](../workflows/cli-operations.md#raport-faktur-z-paczki)

## Przyklady resume flow

Manualny online:

```bash
ksef session online open --id online-demo
ksef session online send --id online-demo --invoice ./fa.xml --wait-status
ksef session online close --id online-demo
```

Manualny batch:

```bash
ksef session batch open --id batch-demo --zip ./batch.zip
ksef session batch upload --id batch-demo --parallelism 4
ksef session batch close --id batch-demo --wait-status --wait-upo
```

One-shot z checkpointem i recovery po przerwaniu:

```bash
ksef send batch --zip ./batch.zip --save-session batch-demo
# jesli proces zostal przerwany po zapisaniu checkpointu:
ksef session show --id batch-demo
ksef session batch upload --id batch-demo --parallelism 4
ksef session batch close --id batch-demo --wait-status --wait-upo
```

## `ksef upo get`

```text
Usage: ksef upo get [OPTIONS]

Options:
  --session-ref TEXT    [required]
  --invoice-ref TEXT
  --ksef-number TEXT
  --upo-ref TEXT
  --out TEXT            [required]
  --overwrite
  --base-url TEXT
```

Walidacja:
- dokladnie jedno z: `--invoice-ref`, `--ksef-number`, `--upo-ref`.

## `ksef upo wait`

```text
Usage: ksef upo wait [OPTIONS]

Options:
  --session-ref TEXT         [required]
  --invoice-ref TEXT
  --upo-ref TEXT
  --batch-auto
  --poll-interval FLOAT      [default: 2.0]
  --max-attempts INTEGER     [default: 60]
  --out TEXT
  --overwrite
  --base-url TEXT
```

Walidacja:
- dokladnie jeden tryb: `--invoice-ref` albo `--upo-ref` albo `--batch-auto`.

## `ksef export run`

```text
Usage: ksef export run [OPTIONS]

Options:
  --from TEXT
  --to TEXT
  --date-type TEXT          [default: Issue]
  --subject-type TEXT        [default: Subject1]
  --restrict-to-permanent-storage-hwm-date / --no-restrict-to-permanent-storage-hwm-date
  --only-metadata
  --compression TEXT        [default: zip]
  --poll-interval FLOAT      [default: 2.0]
  --max-attempts INTEGER     [default: 120]
  --out TEXT                 [required]
  --base-url TEXT
```

Uwagi:
- `--only-metadata` pobiera tylko `_metadata.json` bez XML faktur.
- `--compression zip|targz` wybiera `compressionType` w `InvoiceExportRequest`; ZIP pozostaje domyslny.
- dla eksportu przyrostowego uzyj `--date-type PermanentStorage` razem z `--restrict-to-permanent-storage-hwm-date`.

## Exit codes

- `0` sukces
- `2` blad walidacji
- `3` blad auth/token
- `4` retry exhausted / rate-limit
- `5` blad API KSeF (takze `health check` z wynikiem `FAIL`)
- `6` blad konfiguracji/srodowiska
- `7` `CIRCUIT_OPEN` — **zarezerwowany, nieużywany**: żadna komenda CLI go nie podnosi
  (polityka z `cli/policies/circuit_breaker.py` nie jest podłączona do kodów wyjścia,
  a wartość jest utrwalona w `cli/exit_codes.py` i w `tests/cli/unit/test_exit_codes.py`)
- `8` blad I/O

## Bezpieczenstwo tokenow

- Rekomendacja dla sekretow auth: nie podawaj ich bezposrednio w argumentach CLI.
  - interaktywnie: pomin opcje sekretu i wpisz wartosc w ukrytym prompcie,
  - automatyzacja: uzyj zmiennych srodowiskowych (np. `KSEF_TOKEN`) albo managera sekretow.

- Domyslnie CLI wymaga systemowego keyringu do zapisu tokenow.
- Gdy keyring jest niedostepny, mozliwy jest fallback szyfrowany przez klucz z env:

```bash
KSEF_CLI_TOKEN_STORE_KEY=<TWOJ_KLUCZ>
```

- Plaintext fallback do `tokens.json` pozostaje domyslnie zablokowany i jest tylko trybem awaryjnym.
- Mozesz go jawnie wlaczyc (niezalecane) tylko gdy to konieczne:

```bash
KSEF_CLI_ALLOW_INSECURE_TOKEN_STORE=1
```

- Gdy CLI faktycznie uzyje plaintext fallback, wypisuje jawne ostrzezenie o niezabezpieczonym zapisie tokenow.
- Na Windows plaintext fallback jest zablokowany nawet po ustawieniu tej zmiennej; uzyj keyringa albo fallbacku szyfrowanego.
- Gdy keyring jest obecny, ale backend zwraca blad, CLI automatycznie przechodzi na dostepny fallback (`KSEF_CLI_TOKEN_STORE_KEY` lub awaryjny plaintext poza Windows).
- `ksef health check` dopisuje do wyniku check `token_store` z aktualnym trybem polityki
  token-store jako jedno z:
  - `keyring`
  - `encrypted-fallback`
  - `plaintext-fallback`
  - `unavailable`
  Tryby `plaintext-fallback` i `unavailable` dają status `WARN`, pozostałe `PASS`.
- Funkcja `run_preflight()` z `ksef_client.cli.diagnostics.checks` zwraca ten sam tryb
  w checku `token_store` (tam zawsze ze statusem `PASS`), ale **nie jest wywoływana
  z żadnej komendy CLI** — jest dostępna tylko dla kodu Pythona (np. własnego skryptu
  diagnostycznego). Za `ksef health check` odpowiada `run_health_check`
  z `ksef_client.cli.sdk.adapters`.

Lokalizacja token fallback:
- Windows: `%LOCALAPPDATA%/ksef-cli/tokens.json`
- Linux/macOS: `~/.cache/ksef-cli/tokens.json`

## Odporność configu

- Zapis `config.json` jest atomowy (tmp + rename), aby ograniczyc ryzyko uszkodzenia pliku.
- Gdy `config.json` jest uszkodzony (niepoprawny JSON albo korzeń nie jest obiektem JSON),
  CLI przenosi go do pliku `config.corrupt-<timestamp>.json` i startuje z pustym configiem.
- Analogicznie traktowany jest cache metadanych tokenow (`cache.json`): przy niepoprawnym
  JSON-ie albo nieoczekiwanym kształcie (brak słownika `profiles`) CLI przenosi go do
  `cache.corrupt-<timestamp>.json` i dalej pracuje z pustym cache metadanych. Operacja
  wypisuje ostrzeżenie runtime zamiast po cichu ignorowac uszkodzony plik.
- `config.corrupt-...` trafia do katalogu konfiguracji, a `cache.corrupt-...` do katalogu
  cache (patrz „Lokalizacje plikow CLI”); znacznik czasu jest w UTC (`%Y%m%dT%H%M%SZ`).

## Lokalizacje plikow CLI

- Konfiguracja:
  - Windows: `%APPDATA%/ksef-cli/config.json`
  - Linux/macOS: `~/.config/ksef-cli/config.json`
- Cache metadanych:
  - Windows: `%LOCALAPPDATA%/ksef-cli/cache.json`
  - Linux/macOS: `~/.cache/ksef-cli/cache.json`
- Checkpointy resumable sesji:
  - Windows: `%LOCALAPPDATA%/ksef-cli/sessions/<profile>/<id>.json`
  - Linux/macOS: `~/.cache/ksef-cli/sessions/<profile>/<id>.json`
- Fallback token store:
  - Windows: `%LOCALAPPDATA%/ksef-cli/tokens.json`
  - Linux/macOS: `~/.cache/ksef-cli/tokens.json`
- Kopia uszkodzonego configu:
  - `config.corrupt-<timestamp>.json` w tym samym katalogu co `config.json`.
- Kopia uszkodzonego cache metadanych:
  - `cache.corrupt-<timestamp>.json` w tym samym katalogu co `cache.json`.

Uwagi:
- checkpointy sesji sa zapisywane atomowo,
- poza Windows CLI probuje wymusic uprawnienia `0600`,
- checkpointy nie zawieraja tokenow ani tresci faktur.

## JSON contract (`--json`)

```json
{
  "ok": true,
  "command": "invoice.list",
  "profile": "demo",
  "data": {},
  "errors": [],
  "meta": {
    "duration_ms": 120
  }
}
```

Uwagi:
- w zdarzeniach informacyjnych (`command=info`) pole `profile` moze byc `null`,
- `--json` moze wypisac **wiecej niz jeden dokument** (jeden na linie): ostrzezenia
  (`command=info`, np. o sekrecie podanym w opcji) poprzedzaja dokument wyniku.
  Konsument powinien czytac stdout linia po linii i brac ostatni dokument jako
  wynik, a dokumenty z `command=info` traktowac jako ostrzezenia,
- w bledzie: `ok=false`, a `errors` zawiera `code`, `message`, opcjonalnie `hint`.

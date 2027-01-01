# راهنمای Demo استاد — AWSS (Automated Web Security Assessment Framework)

> این راهنما بر اساس قابلیت‌ها، مسیرها، endpointها و دستورهای واقعی موجود در مخزن AWSS تنظیم شده است. هیچ اسکن زنده‌ای روی شبکهٔ واقعی انجام نمی‌شود؛ مثال‌های اسکن از برنامهٔ نمونهٔ محلی یا محیط آزمایشی دارای مجوز استفاده می‌کنند.
>
> نام‌های اجرایی پیشنهادی در این راهنما `awss` و `awss-web` هستند. نام بسته پایتون، فایل تنظیمات، متغیرهای محیطی، دیتابیس و برخی کلیدهای گزارش برای سازگاری عقب‌رو همچنان شناسه‌های `webvigil` را حفظ کرده‌اند.

## پیش‌نیازها و نکات ایمنی

- برای تست‌های مجزا از دیتابیس موقت (`WEBVIGIL_DATABASE_PATH`) یا خروجی فایل جداگانه استفاده کنید؛ دیتابیس محلی کاربر را به‌عنوان دادهٔ تست به‌کار نبرید.
- برای جلوگیری از آسیب یا اسکن غیرمجاز، فقط از برنامه نمونه محلی (`scripts/serve-fixture-app.py`) یا محیط آزمایشی دارای مجوز کتبی استفاده کنید.
- حالت `active` بدون `--authorized-by` (در CLI) یا `authorized_by` (در API/Dashboard) رد می‌شود.
- چک تزریق دستور سیستم‌عامل (`injection.cmdi.os`) همیشه در موتور اسکن غیرفعال (hard-disabled) است و با هیچ پروفایل یا opt-in فعال نمی‌شود.

---

## ۱. راه‌اندازی سرویس‌ها

دو روش استاندارد وجود دارد:

- **روش سریع (Windows):** اجرای `start-awss.bat` از ریشهٔ پروژه.
  - API و Dashboard را در دو پنجرهٔ جداگانهٔ `cmd /k` باز می‌کند و خروجی راه‌اندازی را در فایل محلی `awss-startup.log` ثبت می‌کند (این فایل در Git نادیده گرفته می‌شود).
  - قبل از اجرا، پورت‌های `8000` و `3000` را برای جلوگیری از اجرای تکراری بررسی می‌کند.
- **روش دستی (در دو ترمینال جداگانه):**
  - **Backend API:** `uv run awss-web serve --host 127.0.0.1 --port 8000`
  - **Frontend Dashboard (در پوشه `web`):** `pnpm.cmd dev`

## ۲. بررسی سلامت سرویس‌ها (Health Checks)

- **API Health:** `GET http://127.0.0.1:8000/api/health` (تنها endpoint عمومی در کنار setup؛ پاسخ `{"status": "ok", "version": "..."}` می‌دهد).
- **مستندات تعاملی API (Swagger UI):** `http://127.0.0.1:8000/docs`
- **Dashboard:** `http://127.0.0.1:3000`

## ۳. احراز هویت (Authentication)

- **اولین اجرا (Single-User Setup):** به مسیر `/setup` هدایت می‌شوید و حساب کاربری واحد (`POST /api/setup`) را ایجاد می‌کنید. پس از ثبت اولین کاربر، `/api/setup` پاسخ `409` برمی‌گرداند.
- **ورود:** مسیر `/login` (`POST /api/auth/login`) با نشست مبتنی بر کوکی `HttpOnly` و `SameSite=Lax` (JWT با امضای `HS256`).
- **تنظیمات و تغییر رمز عبور:** مسیر `/settings` (`POST /api/auth/password`). تغییر رمز عبور، توکن‌های نشست قبلی را نامعتبر می‌کند.
- **خروج:** از منوی برنامه (`POST /api/auth/logout`).

## ۴. ایجاد اسکن مجاز (New Scan)

- **از طریق Dashboard:** مسیر `/scans/new`
  1. آدرس هدف مجاز (مثلاً برنامه محلی Fixture روی `http://127.0.0.1:9100`) را در فیلد **Target** وارد کنید.
  2. **Mode** (`passive` یا `active`) و **Scope** (`host` یا `subdomains`) را انتخاب کنید.
  3. **Max pages**، **Delay between requests (ms)** و گزینه **Follow robots.txt** را در صورت نیاز تنظیم کنید.
  4. در صورت انتخاب حالت `active`، فیلد **Authorized by** اجباری است و در تمام گزارش‌ها ثبت می‌شود.
  5. در بخش **Checks to disable for this scan** می‌توان چک‌های مجاز را برای آن اسکن غیرفعال کرد.
- **از طریق CLI (روی Fixture محلی):**
  ```cmd
  uv run python scripts/serve-fixture-app.py
  uv run awss scan http://127.0.0.1:9100 --profile passive_only
  uv run awss scan http://127.0.0.1:9100 --mode active --profile safe_active --authorized-by "professor-demo"
  ```
- فهرست کامل چک‌ها در مسیر `/checks` (`GET /api/checks`) قابل مشاهده است.

## ۵. انتخاب پروفایل اسکن (Scan Profiles)

پروفایل‌ها از `GET /api/config/profiles` خوانده می‌شوند و شمارش passive/active با استفاده از `GET /api/checks` نمایش داده می‌شود:

- **`passive_only` (پیش‌فرض):** فقط چک‌های passive؛ بدون نیاز به `authorized_by` و ناسازگار با حالت `active`.
- **`safe_active`:** چک‌های passive به‌همراه چک‌های active مجاز؛ در حالت `active` نیازمند `authorized_by` است. تعداد چک‌ها از registry فعلی خوانده می‌شود و در این راهنما عدد ثابتی اعلام نمی‌شود.
- **`advanced_authorized`:** شامل مجموعهٔ `safe_active` به‌همراه امکان opt-in صریح برای `injection.xss.stored` (پیش‌فرض خاموش).
  - در Dashboard، چک‌باکس `Enable stored XSS opt-in (injection.xss.stored)` فقط در ترکیب `advanced_authorized` + `active` نمایش داده می‌شود و پیش‌فرض بدون تیک است.
  - محدودیت‌های پروفایل (`injection.xss.reflected`: ۱۰۰، `injection.xss.stored`: ۵۰) در اسکنرها اعمال می‌شوند.
  - `opt_in_checks` بدون پروفایل صریح یا با مقدار `injection.cmdi.os` در API با خطای `422` رد می‌شود.

## ۶. چرخه حیات و وضعیت اسکن (Scan Lifecycle)

در صفحه فهرست اسکن‌ها (`/scans`) و صفحه جزئیات (`/scans/<id>`) وضعیت‌های زیر نمایش داده می‌شوند:

- `queued` (در صف؛ سقف صف `MAX_QUEUED_SCANS = 100`)
- `running` (در حال اجرا؛ امکان لغو با `POST /api/scans/{id}/cancel`)
- `completed` (تکمیل‌شده؛ خروجی و گزارش آماده است)
- `failed` (خطای کنترل‌شده یا داخلی؛ پیام امن بدون جزئیات حساس در `error`)
- `cancelled` (لغو شده توسط کاربر)
- `interrupted` (قطع‌شده به‌دلیل راه‌اندازی مجدد سرور)
- حذف اسکن فقط برای وضعیت‌های پایانی (`DELETE /api/scans/{id}`) مجاز است.

## ۷. بررسی یافته‌ها (Findings Review)

در `/scans/<id>` (`GET /api/scans/{id}/findings`):

- فیلتر بر اساس حداقل شدت (`severity`)، شناسه چک (`check_id`) و جستجوی متنی (`q`؛ escaping امن برای `LIKE`) در دسترس است.
- صفحه‌بندی مبتنی بر cursor (`Load more`) و شمارنده کل یافته‌ها نمایش داده می‌شود.
- جدول فناوری‌های شناسایی‌شده (`TechnologiesTable`) و نسخه ابزار در همان صفحه قرار دارند.

## ۸. تفسیر شدت، اطمینان و شواهد (Severity & Evidence)

- **Severity Summary:** خلاصه تعداد یافته‌ها بر اساس `CRITICAL`، `HIGH`، `MEDIUM`، `LOW` و `INFO`.
- هر یافته شامل `title`، `description`، `location` (`url`، `method`، `param`، `header`، `cookie`)، `evidence`، `remediation`، `cwe`، `references` و `fingerprint` پایدار است.
- تمام رشته‌های کنترل‌شده توسط هدف قبل از نمایش از لایه خنثی‌سازی (`display` / `safe_text`) و کنترل لینک (`isHttpUrl`) عبور می‌کنند.

## ۹. Suppress و Unsuppress یافته‌ها

از طریق `POST /api/scans/{scan_id}/findings/{finding_id}/suppression?scope=single|global`:

- **تکی (`single`):** فقط روی همان یافته در همان اسکن اعمال می‌شود.
- **سراسری (`global`):** روی تمام یافته‌های دارای همان `fingerprint` (حتی در اسکن‌های بعدی) اعمال می‌شود.
- رویدادها به‌صورت **append-only** در جدول `suppression_event` ذخیره می‌شوند؛ نتیجه خام اسکن تغییر نمی‌کند.
- با گزینه **Show suppressed** در فیلتر یافته‌ها می‌توانید موارد سرکوب‌شده را نیز مشاهده یا دوباره فعال (`unsuppress`) کنید.

## ۱۰. هشدارها و خطاهای چک (Scan Diagnostics)

در `/scans/<id>`، اگر `warnings` یا `check_errors` غیرخالی باشد، بخش **Scan diagnostics** (`Scan warnings & check failures`) با هشدار پوشش ناقص نمایش داده می‌شود تا یک اسکن ناقص به‌اشتباه به‌عنوان اسکن کاملاً تمیز تعبیر نشود. جزئیات traceback در پاسخ API (`CheckErrorOut`) ارسال نمی‌شود.

## ۱۱. دریافت و بررسی گزارش‌ها (Reports)

فرمت‌های پشتیبانی‌شده در `GET /api/scans/{id}/report?format=json|sarif|html|md&download=true|false`:

- **JSON** (`application/json`) — شامل کلیدهای `suppressions` و `profile` تحت `webvigil`.
- **SARIF 2.1.0** (`application/sarif+json`) — مناسب CI/CD، دارای annotation تحت `tool.driver.properties.webvigil`.
- **HTML** (`text/html`) — همراه با CSP ایزوله (`sandbox; default-src 'none'; style-src 'unsafe-inline'`) و `X-Content-Type-Options: nosniff`.
- **Markdown** (`text/markdown`) — شامل بخش‌های `Scan profile` و `Suppressed findings` با escaping جدول.
- در CLI:
  ```cmd
  uv run awss report scan.json --format md
  uv run awss report scan.json --format sarif
  ```

## ۱۲. محدودیت‌های امنیتی و استفاده مسئولانه

- **SSRF / Address Guard:** هر نام میزبان یک‌بار resolve می‌شود و برای اهداف عمومی، اتصال به آدرس‌های loopback/private/link-local/reserved مسدود می‌شود.
- **گزارش و UI امن:** روی Windows، `chmod(0o600)` فقط پرچم read-only را تغییر می‌دهد؛ دسترسی به فایل `webvigil.db` از طریق NTFS ACL پوشه مدیریت می‌شود.
- **بدون اسکن مخرب:** قابلیت‌های نوشتن روی هدف (`stored_xss`، `file_upload`، `csrf_confirm`، `submit_post_forms`، `test_logout`) به‌صورت پیش‌فرض خاموش‌اند و نیاز به حالت `active` و تأیید صریح دارند.
- **محدوده مجاز:** فقط سیستم‌هایی را اسکن کنید که مالک آن هستید یا مجوز کتبی آزمایش دارید.

---

## بررسی‌های فنی و تست‌های هدفمند (بدون دیتابیس اصلی)

- OpenAPI و تایپ‌ها: `uv run python scripts/dump-openapi.py` و `pnpm.cmd --dir web gen:api`
- Frontend: `pnpm.cmd --dir web typecheck`، `pnpm.cmd --dir web lint`، `pnpm.cmd --dir web test`
- Inventory بدون Git: `uv run pytest tests/unit/test_sensitive_point_inventory.py -v`
- آزمون‌های واحد: `uv run pytest tests/unit -q` (در صورت اجرای کامل، موارد وابسته به پلتفرم یا محیط را جداگانه در نتیجه ثبت کنید).

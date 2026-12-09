# شرح ReconX بالعربي

> **الملف ده ليه؟** ده شرح بالعربي المصري للمشروع كله، مكتوب إنك تفهم النظام من الأول للآخر وتقدر تتكلم عنه في مناقشة التخرج. المصطلحات التقنية سايبها بالإنجليزي (زي ما بتتكتب في الكود والفريق)، وبعدها بشرح معناها بالعربي وأدي مثال من ReconX نفسه.

---

## 1. المشروع أصلاً بيحل مشكلة إيه؟

لما حد يعمل **Reconnaissance** (استطلاع أمني) على تارجت مسموح بيه، بيحتاج يشغّل أدوات كتير:

`dig`, `subfinder`, `amass`, `naabu`, `nmap`, `httpx`, `whatweb`, `katana`, `ffuf`, `gobuster`, `nuclei`

كل أداة ليها أوامرها وفلاجزها، وكل أداة بترجع شكل output مختلف. وبعد ما تخلص لازم تدمج النتايج، تشيل التكرار، وتفهم مين لقى إيه. وكل ده ممكن يكون فيه أخطاء أو يطلع غير آمن لو التارجت مش مستهدف صح.

**ReconX** بيعمل العملية دي بطريقة منظمة: بتدخل target واحد، بيتأكد إنه سليم ومصرح بيه، بيشغّل الأدوات بالترتيب، بيجمع النتايج، بيوحّدها في شكل واحد (`ScanReport`)، بيشيل التكرار، وبيطلعلك تقرير.

> **مثال:** بدل ما تكتب 11 أمر بنفسك وتجمع 11 شكل output، بتكتب `python cli.py` وتدخل `127.0.0.1:8080` وتختار نوع الفحص، والتقرير بيطلع موحّد.

---

## 2. الصورة الكبيرة: فيه إيه فعلاً وفيه إيه تصميم؟

دي أهم نقطة عشان الدقة في المناقشة:

| المكوّن | موجود في المشروع ده؟ | الحقيقة |
| --- | --- | --- |
| Security Module | ✅ موجود ومتنفّذ ومختبر | ده الجزء اللي إحنا شايفين كوده |
| Web Frontend / Backend | ❌ مش موجود | ده تصميم النظام الكامل (Final Architecture) |
| AI Analysis Module | ❌ مش موجود | تصميم مقترح |
| PostgreSQL Database | ❌ مش موجود | تصميم مقترح |
| Authentication / Users / RBAC | ❌ مش موجود | تصميم مقترح |

**Security Module** هو الكود الموجود فعلاً. الباقي إحنا بنصممه وبنشرحه كجزء من النظام النهائي، بس **من غير ما نقول إننا شفنا كوده** لأنه مش موجود في الـ workspace.

> عشان كده في أي سؤال في المناقشة: "هل ده متنفّذ؟" لازم تكون الإجابة دقيقة. "ده موجود في الـ Security Module" أو "ده تصميم للـ integrated platform بس مش متنفّذ في الريبو ده".

---

## 3. الـ Architecture باختصار

### 3.1 الـ Layered Architecture

المشروع مبني على طبقات:

1. **Entry points (نقط الدخول):**
   - `cli.py` - تطبيق سطر أوامر تفاعلي.
   - `api/main.py` - خدمة FastAPI بتستقبل HTTP requests.
2. **Security gates (بوابات الأمان):**
   - `utils/target_validation.py` - التأكد إن التارجت شكله سليم وآمن.
   - `core/scope_guard.py` - التأكد إن التارجت في الـ scope ومصرّح بيه، وكتابة القرار في `logs/audit.log`.
3. **Orchestration (التنسيق):**
   - `core/orchestrator.py` - بيقرر يشغّل إيه امتى، وبيتابع الوقت والـ cancel والأخطاء.
4. **Engines (المحركات):**
   - `core/*_scan.py` - كل أداة ليها ملف فيه بناء الأمر، التشغيل، وتحليل الـ output.
5. **Shared execution (التنفيذ الموحّد):**
   - `utils/tool_runner.py` - بيشغّل أي أداة بشكل آمن مع timeout وحد أقصى للـ output.
6. **Processing (معالجة النتايج):**
   - `core/normalization.py` - بيحوّل كل output لشكل واحد.
   - `core/dedup.py` - بيشيل التكرار.
7. **Output (المخرجات):**
   - `schemas.py` - العقد (`ScanReport`).
   - `reporting/cli_report.py` - التقرير في التيرمينال.
   - `api/main.py` - التقرير JSON عبر الـ API.

**ليه الطبقات دي مهمة؟** عشان أي حاجة جديدة تتضاف في مكان واحد: أداة جديدة = engine جديد + adapter، من غير ما نلمس باقي النظام.

### 3.2 Dependency Map (مين بيعتمد على مين)

- `core/orchestrator.py` هو الـ **hub**: بيعتمد على 12 module محلي.
- `utils/tool_runner.py` و `utils/target_validation.py` هما **الأساس المشترك**: تقريباً كل engine بيعتمد عليهم.
- `schemas.py` و `config.py` هما **leaf contracts**: مش بيعتمدوا على حاجة محلياً.
- الـ adapters **مش بتلف على المحركات**: كل adapter بيستورد الـ command builder والـ parser بتاع الـ engine، فالأوامر مش ممكن تختلف بين الطبقتين.

> **مثال:** `adapters/nmap.py` بيستورد `build_nmap_command` و `_parse_nmap_xml` من `core/network_scan.py`.

---

## 4. رحلة التارجت من أول الإدخال لحد التقرير

### 4.1 على مستوى المستخدم (CLI)

```
python cli.py
  -> أدخل التارجت
  -> اختار نوع الفحص (web / network / full)
  -> اختار الوضع (passive / active)
  -> أكّد إنك مصرّح (yes)
  -> اختار عمق Nmap (لو active + network/full)
  -> الفحص بيبدأ
  -> التقرير بيتطبع + ملف JSON بيتحفظ في reports/
```

### 4.2 على مستوى الكود

| الخطوة | الملف | الدالة |
| --- | --- | --- |
| تجهيز الـ logging | `utils/logging_setup.py` | `setup_logging` |
| التأكد من شكل التارجت | `utils/target_validation.py` | `validate_target` |
| تشغيل الفحص | `core/orchestrator.py` | `run_scan` |
| التأكد من التصريح | `core/scope_guard.py` | `authorize_target_and_log` |
| تنفيذ كل أداة | `utils/tool_runner.py` | `run_tool` / `run_tool_record` |
| توحيد النتايج | `core/normalization.py` | `normalize_*` |
| شيل التكرار | `core/dedup.py` | `dedupe` |
| طباعة التقرير | `reporting/cli_report.py` | `print_report` |
| حفظ JSON | `cli.py` | `save_json_report` |

### 4.3 ترتيب الأدوات الفعلي (من الكود)

**FULL + ACTIVE + domain:**

```
dig -> subfinder -> amass -> httpx -> WhatWeb -> Katana -> FFUF -> Gobuster -> Nuclei -> Naabu -> Nmap
```

**WEB + ACTIVE + domain:** نفس الترتيب من غير Naabu و Nmap.

**NETWORK + ACTIVE:** `Naabu -> Nmap`.

**WEB + ACTIVE + IP مع port محدد:** `Nmap -p <port>` (فحص خدمة) -> `httpx` -> الـ web pipeline.

> ليه الترتيب ده؟ عشان كل أداة بتغذي اللي بعدها: الـ DNS والصب-دومينز بيغذوا الـ httpx، والـ httpx بيغذي الأدوات اللي بتحتاج URL حي.

---

## 5. المكونات الأساسية واحدة واحدة

### 5.1 Target Validation - التحقق من شكل التارجت

- **English term:** Target-shape validation.
- **بالعربي:** التأكد إن اللي المستخدم كتبه هو domain أو IP أو CIDR سليم، ومش حاجة ممكن تتفسر كـ command-line option أو فيها حاجة خطيرة.
- **مثال من ReconX:** `validate_target("http://127.0.0.1:8080")` بيرجع `TargetSpec(raw="127.0.0.1", host="127.0.0.1", kind="ip", port=8080, display="http://127.0.0.1:8080")`.
- **ليه مهم؟** لو التارجت فيه مسافات أو يبدأ بـ `-` أو فيه `;` ممكن يتحول لـ injection أو يخلي الأداة تاخده كـ option. ده **إجباري دايماً** ومش بيتأثر بإعدادات الـ scope.

**TargetSpec** فيها:
- `raw` و `host`: شكل الهوست بس، آمن للـ argv.
- `port`: البورت اللي المستخدم طلبه.
- `display`: الشكل اللي بيظهر في التقرير (بس فيه الـ scheme والبورت).
- `kind`: `domain` / `ip` / `cidr`.

> **ليه نفصلهم؟** عشان الأدوات تاخد الجزء الآمن، والإنسان يشوف الجزء الكامل. ده قرار تصميمي مهم.

### 5.2 Scope Guard - بوابة التصريح

- **English term:** Authorization / scope enforcement.
- **بالعربي:** التأكد إن المستخدم مسموح له يفحص التارجت ده، بناءً على scope file أو تأكيد يدوي أو إعداد مخصوص، مع تسجيل كل قرار.
- **مثال:** لو عندك `scope.txt` مكتوب فيه `127.0.0.1`، والتارجت `127.0.0.1` -> مسموح. لو التارجت `8.8.8.8` -> مرفوض حتى لو المستخدم قال "أنا مصرح".
- **ليه مهم؟** عشان الفحص بدون تصريح غير قانوني وغير أخلاقي. وكل قرار (سواء مسموح أو مرفوض) بيتكتب في `logs/audit.log`.

**الـ Policy Matrix:**

| الحالة | النتيجة |
| --- | --- |
| Scope file والتارجت جواه | مسموح |
| Scope file والتارجت براه | مرفوض (حتى مع override) |
| مفيش scope file + تأكيد يدوي | مسموح لو المستخدم قال yes |
| مفيش scope file + `i_am_authorized` | مسموح |
| مفيش scope file + `allow_any_target: true` | مسموح |
| مفيش scope file + مش interactive | مرفوض |
| `deny_private_targets: true` وتارجت private/loopback | مرفوض دايماً |

### 5.3 Orchestrator - المايسترو

- **English term:** Orchestration.
- **بالعربي:** المكوّن اللي بيقرر يشغّل إيه وامتى، بيتابع الوقت، بيوقف لو المستخدم لغى، وبيكمل لو أداة فشلت.
- **مثال:** لو Nuclei فشلت في `FULL` scan، الـ orchestrator بيسجل الخطأ ويكمّل على Naabu و Nmap، والنتيجة تبقى `PARTIAL` مش `FAILED`.
- **ليه مهم؟** عشان فشل أداة واحدة مش المفروض يضيع الفحص كله، وفي نفس الوقت ما نقولش إن الفحص نجح وهو ناقص.

**مفاهيم مرتبطة:**
- **Deadline:** مدة قصوى للفحص كله (`deadline_seconds`).
- **Cancellation:** إلغاء تعاوني بين المراحل، وبيموت الـ process group.
- **Failure isolation:** كل مرحلة معزولة في `_stage()`.
- **Status semantics:** `DONE` / `PARTIAL` / `FAILED` / `CANCELLED`.

### 5.4 Tool Runner - المشغّل الآمن للأوامر

- **English term:** Async subprocess execution.
- **بالعربي:** الغلاف اللي بيشغّل أي أداة كـ process منفصل، بأمان.
- **مثال:** `nmap -sV -T4 --top-ports=1000 -oX - -- 127.0.0.1`.

**بيعمل إيه؟**
- `asyncio.create_subprocess_exec` - من غير shell، فمفيش command injection من الـ shell.
- `start_new_session=True` - الـ process بيبقى في process group خاصة.
- Timeout إجباري - مفيش timeout لانهائي.
- عند الـ timeout أو الـ cancel: `os.killpg` بيقتل الـ group كلها، بما فيهم الأبناء.
- قراءة stdout/stderr بالتدريج مع حد أقصى (8 MiB / 64 KiB) عشان أداة كتيرة الكلام ما تستهلكش الذاكرة.
- أخطاء مصنّفة: `missing`, `timeout`, `execution`, `parse`, `invalid-input`.

> **ليه ده مهم جداً؟** أي أداة ممكن تعلق أو تطلع output ضخم. من غير الحدود دي الفحص ممكن يعلّق السيرفر أو يقع.

### 5.5 Engines - المحركات

كل أداة ليها engine في `core/`:

| الأداة | الملف | الدالة العامة |
| --- | --- | --- |
| Nmap | `core/network_scan.py` | `scan_network` |
| Naabu | `core/naabu_scan.py` | `scan_ports` |
| Dig | `core/dns_scan.py` | `enumerate_dns` |
| Subfinder / httpx / Nuclei | `core/web_scan.py` | `enumerate_subdomains`, `probe_live_hosts`, `run_nuclei` |
| Amass | `core/amass_scan.py` | `enumerate_subdomains_amass` |
| WhatWeb | `core/whatweb_scan.py` | `fingerprint` |
| Katana | `core/katana_scan.py` | `crawl` |
| Gobuster | `core/gobuster_scan.py` | `discover` |
| FFUF | `core/endpoint_scan.py` | `discover_endpoints` |

كل engine فيه:
- **Command builder** نقي (`build_*_command`) - بيبني argv من غير تنفيذ.
- **Runner** - بينفّذ بالـ tool runner.
- **Parser** - بيحوّل الـ output لهياكل مفهومة، ومتسامح مع السطور الغلط.

### 5.6 Adapters - طبقة التوحيد

- **English term:** Adapter pattern.
- **بالعربي:** غلاف موحّد لكل أداة بيدي نفس الشكل: هل الأداة موجودة؟ إيه الأمر؟ شغّلها ورجّع سجل موحّد.
- **مثال:** `get_adapter("nmap")` بيرجع `NmapAdapter` اللي بيستورد builder و parser من `core/network_scan.py`.

**`ExecutionRecord`** فيه: الأمر (`argv`)، الوقت، المدة، return code، لو حصل timeout، stdout (ممكن truncated)، stderr، نوع الخطأ، والنتيجة المتفسّرة.

> **ليه الأدوات دي بس 7 adapters؟** الـ registry فيه Nmap, Dig, FFUF, Naabu, WhatWeb, Katana, Gobuster. الأدوات التانية (Subfinder, Amass, httpx, Nuclei) متكاملة عن طريق المحركات مباشرة. ده شيء حقيقي في الكود، مش عيب مخفي.

### 5.7 Normalization - توحيد النتايج

- **English term:** Normalization.
- **بالعربي:** تحويل كل أداة لشكل واحد موحّد اسمه `NormalizedFinding`، بحيث باقي النظام ما يبقاش فارق معاه مين الأداة اللي لقيت المعلومة.
- **مثال:** Nmap بيدي `<port portid="22"><state state="open"/>...` وده بيتحول لـ:

```json
{
  "finding_type": "port",
  "asset": "127.0.0.1:22",
  "value": "22/tcp",
  "ip": "127.0.0.1",
  "port": 22,
  "protocol": "tcp",
  "service": "ssh",
  "source_tool": "nmap"
}
```

- **ليه مهم؟** عشان الـ Web Module والـ AI Module يقدروا يستهلكوا النتايج من غير ما يعرفوا كل أداة بتطلع إيه.

**`NormalizedFinding` فيها 23 field** منهم: `asset`, `asset_type`, `finding_type`, `value`, `host`, `ip`, `port`, `protocol`, `url`, `path`, `status_code`, `service`, `technology`, `version`, `source_tool`, `severity`, `verification_status`, `metadata`, `discovered_at`, `sources`.

### 5.8 Deduplication - شيل التكرار

- **English term:** Deterministic deduplication.
- **بالعربي:** لو أكتر من أداة لقوا نفس الحاجة، نخليها سطر واحد بس مع الاحتفاظ بمصادرها كلها.
- **مثال:** Naabu قال البورت 80 مفتوح، و Nmap قال نفس البورت closed - النظام بيفضل `open` لأنه الأهم عملياً، وبيجمع المصادر `["naabu", "nmap"]`.
- **الـ key بيختلف حسب النوع:**
  - Port: `(ip|host, port, protocol)`
  - Subdomain/Host: الـ host بعد التوحيد
  - Endpoint: URL موحّد + status
  - Technology: URL/host + tech + version
  - DNS: host + record type + value
  - Vulnerability signal: URL + template identity + matcher + sorted extracted + type

> **ليه مهم؟** من غير شيل التكرار التقرير بيبقى فيه نفس الحاجة مكررة، والأرقام تبقى مضللة. ومع ذلك لازم ما نشيلش حاجات مختلفة (زي template مختلف على نفس الـ URL).

### 5.9 Schemas - العقد بين الفرق

- **English term:** Data contract.
- **بالعربي:** الشكل الثابت اللي الفريقين التانيين (Web و AI) متفقين عليه.
- **مثال:** `ScanReport` فيه `schema_version`, `scan_id`, `target`, `status`, `network`, `web`, `dns`, `findings`, `normalized_findings`, `tool_results`, `errors`.
- **ليه مهم؟** أي تغيير في الشكل ده بيأثر على 3 modules، عشان كده بيتغير بحذر (`schema_version`).

### 5.10 API - الخدمة

- **English term:** REST API (FastAPI).
- **بالعربي:** خدمة HTTP تعرض إمكانيات الـ Security Module لبرنامج تاني (زي الـ Web Backend).
- **الـ endpoints الموجودة فعلاً:**
  - `GET /health` - التأكد إن الخدمة شغالة.
  - `POST /scan` - بدء فحص، بيرجع `scan_id`.
  - `GET /scan/{scan_id}` - قراءة الحالة أو النتيجة.
- **مثال:**
  - `POST /scan` بـ `{"target":"127.0.0.1:8080","scan_type":"web","mode":"active"}`
  - بيرجع `{"scan_id":"...","status":"started","mode":"active"}`
  - بعدين `GET /scan/<id>` بيرجع `ScanReport`.
- **ملاحظات مهمة:** مفيش authentication للمستخدمين، في rate limit بس. النتايج في الذاكرة (`_SCANS`) ومحدودة بـ 100، وبتضيع لما السيرفر يعيد التشغيل.

### 5.11 CLI - التطبيق التفاعلي

- **English term:** Command-line interface.
- **بالعربي:** البرنامج اللي بتستخدمه من التيرمينال.
- **مثال:** `python cli.py` وبعدها بيطلب منك التارجت والنوع والوضع والتأكيد.
- **ميزة مهمة:** التقرير بيتطبع في التيرمينال وبيتحفظ JSON في `reports/`.

### 5.12 Logging - السجلات

- **English term:** Logging and audit trail.
- **بالعربي:** تسجيل كل حاجة حصلت، عشان لو حصل خطأ أو محتاج إثبات تقدر ترجع.
- **`logs/reconx.log`:** أوامر الأدوات والأخطاء والتحذيرات (rotating).
- **`logs/audit.log`:** كل قرار تصريح - ALLOWED أو REFUSED - بمين ومتى وليه.
- **ليه مهم؟** الـ audit log دليل على الالتزام بالتصريح، والـ tool log بيساعد في التشخيص.

### 5.13 Tests - الاختبارات

- **English term:** Automated testing.
- **بالعربي:** 218 اختبار آلي بيتأكدوا إن المكونات شغالة صح.
- **الأمر:** `.venv/bin/python -m pytest -q`
- **النتيجة:** `218 passed`
- **الملفات:** 16 ملف في `tests/`، منهم 45 اختبار للـ target validation و 33 للـ scope guard و 26 للـ adapters.
- **مهم:** الاختبارات دي بتستخدم mocks و fixtures، **مش** فحص حقيقي على تارجتات حقيقية.

---

## 6. الأدوات الـ 11 - إيه الفرق بينهم؟

| الأداة | بتعمل إيه | مثال الأمر الحقيقي |
| --- | --- | --- |
| Nmap | بورتات + خدمات + نسخ + OS | `nmap -sV -T4 --top-ports=1000 -oX - -- <host>` |
| Naabu | اكتشاف بورتات سريع | `naabu -host <host> -json -silent` |
| Dig | سجلات DNS | `dig +noall +answer +time=5 +tries=1 <domain> A` |
| Subfinder | صب-دومينز سريع | `subfinder -d <domain> -silent` |
| Amass | صب-دومينز أعمق وأبطأ | `amass enum -passive -timeout 5 -d <domain>` |
| httpx | هل الـ URL حي؟ | `httpx -silent -json -title -tech-detect -status-code ...` |
| WhatWeb | التقنيات والإصدارات | `whatweb --log-json=/dev/stdout <url>` |
| Katana | زحف على اللينكات | `katana -u <url> -silent -j -d 2 -ob` |
| Gobuster | تخمين مسارات من wordlist | `gobuster dir -u <url> -w <wordlist> -q --no-progress --no-color` |
| FFUF | اكتشاف endpoints بشكل مرن | `ffuf -u <url>/FUZZ -w <wordlist> -mc 200,204,... -of json -o <tmp>` |
| Nuclei | إشارات ثغرات | `nuclei -silent -jsonl -duc -etags intrusive` |

**مقارنات مهمة للمناقشة:**

- **Naabu vs Nmap:** Naabu سريع في اكتشاف البورتات، Nmap بطيء بس بيعرف الخدمة والإصدار. بنشغل Naabu الأول عشان نضيّق القائمة، بعدين Nmap يفحص البورتات دي.
- **httpx vs WhatWeb:** httpx بيقول هل في HTTP حي وإيه الـ status والـ title. WhatWeb بيدخل أعمق ويقول إيه التقنيات والإصدارات.
- **Katana vs Gobuster:** Katana بيمشي على اللينكات الموجودة فعلاً (crawl). Gobuster بيجرب مسارات من wordlist حتى لو مش موجودة في أي صفحة (brute force).
- **Gobuster vs FFUF:** الاتنين تخمين محتوى، بس FFUF مرن أكتر ومخرجاته JSON منظمة، وGobuster تنفيذ مستقل. تشغيل الاتنين بيزود التغطية ويتقاطع في النتايج.
- **Subfinder vs Amass:** Subfinder سريع، Amass أوسع وأبطأ. بناخد اتحاد النتايج.
- **Nuclei vs باقي الأدوات:** الباقي بيوصف **إيه الموجود** (attack surface). Nuclei بيقول **إيه اللي ممكن يكون غلط** (potential vulnerability)، ومش بنقول إنها ثغرة مؤكدة.

---

## 7. الـ Scan Modes

| الوضع | معناه | الأدوات |
| --- | --- | --- |
| **Passive** | جمع معلومات من مصادر عامة من غير ما نبعت ترافيك مباشر للتارجت | dig, subfinder, amass |
| **Active** | بنبعت ترافيك حقيقي للتارجت | httpx, WhatWeb, Katana, FFUF, Gobuster, Nuclei, Naabu, Nmap |

| النوع | معناه |
| --- | --- |
| **Web** | DNS/صب-دومينز + فحص الويب |
| **Network** | بورتات وخدمات (Naabu + Nmap) |
| **Full** | الاتنين مع بعض |

> **ملاحظة حقيقية من الكود:** لو التارجت IP ومختار Web + Passive، مش هيشتغل ولا أداة، لأن الـ web stages محتاجة domain والـ active stages محتاجة active mode. دي حاجة مهم تعرفها لو حد سألك "إيه اللي بيحصل لو...".

---

## 8. التخزين - إيه اللي بيحصل للنتايج؟

حالياً **مفيش database** ولا ORM ولا migrations. التخزين:

- `_SCANS` في الذاكرة (API) - بحد أقصى 100 فحص - **بيضيع عند إعادة التشغيل**.
- `reports/*.json` - الـ CLI بيحفظ التقرير الكامل.
- `logs/reconx.log` و `logs/audit.log`.

**التصميم المقترح (مش متنفّذ):** PostgreSQL كنظام مركزي + object storage للملفات الكبيرة (تقارير raw و PDF). الجداول المقترحة: `users`, `roles`, `permissions`, `sessions`, `targets`, `scan_configurations`, `scans`, `scan_events`, `scan_results`, `assets`, `hosts`, `open_ports`, `subdomains`, `endpoints`, `findings`, `vulnerabilities`, `ai_analyses`, `ai_recommendations`, `reports`, `audit_logs`.

> **ليه PostgreSQL؟** لأن العلاقات كتيرة (مستخدم -> فحص -> أصول -> findings) ومحتاجة transactions و foreign keys، و JSONB مفيد للـ evidence المرن.

---

## 9. الـ AI والـ Auth - تصميم مستقبلي

### AI

**مش موجود في الكود.** التصميم المقترح: خدمة منفصلة، REST API، ومزود LLM مستقل (provider-independent) عشان ما نربطش المشروع بمزود واحد.

**إيه اللي المفروض الـ AI يستقبله؟** findings منظمة ومحدودة، مش raw output ضخم، ومن غير أسرار.
**إيه اللي يرجعه؟** شرح، risk context، اقتراح أولوية، توصيات إصلاح - في هيكل JSON متحقق منه.
**قواعد مهمة:** الـ AI ما يخترعش ثغرات، ما يغيّرش الـ severity أو الـ evidence الأصلي، وما عندوش قدرة يشغّل أدوات أو يغيّر الـ scope.

### Auth

**مش موجود (مفيش users أصلاً).** التصميم المقترح: تسجيل، دخول، Argon2id لتخزين الباسورد، JWT access + refresh، RBAC (admin / analyst / viewer)، صلاحيات على مستوى المستخدم والـ ownership، و rate limiting.

> **نقطة دقيقة:** الـ scope guard الموجود بيحمي **التارجت**، مش المستخدم. يعني حتى لو فيه تصريح للتارجت، مفيش "مين المستخدم ده" في الـ API.

---

## 10. الاختبارات والجودة

- **Framework:** pytest + pytest-asyncio.
- **الأمر:** `cd security-module && .venv/bin/python -m pytest -q`
- **النتيجة:** `218 passed in 8.24s`
- **التوزيع:** 45 target validation، 33 scope guard، 26 adapters، 17 port handling، 14 tool runner، 13 nuclei، 13 naabu، 13 CLI report، 10 orchestrator، 10 endpoint scan، 7 dedup، 4 nmap parsing، 4 nmap normalization، 4 app config، 3 API، 2 normalization.

**إيه اللي الاختبارات بتبتّه؟** الـ parsers، الـ validation، الـ scope، الـ dedup، إدارة الـ processes، الـ adapters، والتقرير.
**إيه اللي مش بتبتّه؟** إن كل أداة حقيقية هتشتغل على تارجت حي. الاختبارات بتستخدم mocks و fixtures، ومحدش بيلمس تارجت حقيقي.

---

## 11. نقاط القوة و نقاط الضعف (للأمانة)

**قوة:**
- Validation و scope إجباريين.
- تنفيذ آمن (argv، timeouts، process groups، output caps).
- Schema موحّد ومُصدَر.
- Normalization و dedup حقيقيين.
- حالة الفحص صادقة (`PARTIAL` مش نجاح وهمي).
- 218 اختبار.

**ضعف / limitations:**
- مفيش Web UI ولا AI ولا Database ولا Auth في الريبو.
- الـ API من غير user authentication.
- النتايج في الذاكرة.
- Nuclei findings محتاجة تحقق يدوي.
- Redirect scope مش متغطي.
- Private-IP policy مش بتعيد resolve الدومين.
- الاختبارات مش live.

> في المناقشة، لما تقول limitation وانت عارف حلّها المقترح، ده بيبقى أقوى من إنك تدّعي إن كل حاجة مثالية.

---

## 12. أسئلة متوقعة وإزاي ترد عليها (باختصار)

**"إيه المشروع بتاعكم؟"**
> ReconX منصة استطلاع أمني مصرح بيها. الجزء المنفّذ فيها هو Security Module: بيوحد 11 أداة أمنية ورا تارجت واحد متحقق منه، وبيطلع تقرير JSON موحّد بعد شيل التكرار. والنظام الكامل بيضم Web Platform و AI Module و PostgreSQL.

**"ليه Python؟"**
> لأن أغلب أدوات الأمن والـ parsing سريعة التطوير فيها، والـ asyncio مناسب لتشغيل subprocesses متوازية، وFastAPI وPydantic بيدوا API وvalidation قويين. والأدوات نفسها سطحية الـ integration عن طريق subprocess.

**"ليه FastAPI؟"**
> Async، Pydantic validation، توثيق OpenAPI تلقائي، وسهل يكون ورا gateway authenticated.

**"إيه الفرق بين Naabu و Nmap؟"**
> Naabu سريع لاكتشاف البورتات المفتوحة، Nmap بيعمل service/version/OS detection. بنشغل Naabu الأول وبعدين Nmap على البورتات دي. لو المستخدم حدد port معين، Naabu بيتخطى.

**"إزاي بتشيلوا التكرار؟"**
> كل finding بيتحول لـ canonical key حسب نوعه. لو المفتاح متكرر، بندمج الـ sources والـ metadata بدل ما نضيف سطر جديد. وممكن نفضل `open` على `closed`.

**"إزاي بتضمنوا إن الفحص مصرح بيه؟"**
> Target validation الأول (إجباري)، وبعدين scope guard بيطبق policy matrix، وكل قرار بيتكتب في audit.log. والـ API ما بيقدرش يسأل تفاعلياً، فمحتاج scope file أو allow_any_target.

**"إيه اللي بيحصل لو أداة فشلت؟"**
> `_stage()` بيسجل الخطأ ويكمّل المراحل التانية، والنتيجة تبقى `PARTIAL`. الأداة الغائبة بتبقى `NOT INSTALLED`. الفحص مش بيقع.

**"إيه حدود المشروع؟"**
> المنفّذ هو Security Module. الـ Web والـ AI والـ DB والـ Auth تصميم للنظام الكامل ومش موجودين في الريبو. وده طبيعي في مشروع متعدد الوحدات.

**"إزاي ده مختلف عن إنك تشغل Nmap يدوياً؟"**
> Nmap أداة واحدة. ReconX بيوحد 11 أداة، بيتحقق من التارجت، بيصرح بيه، بيحدد الوقت والموارد، بيوحد النتايج، بيشيل التكرار، وبيطلع contract للـ AI والـ Web.

---

## 13. خريطة الملفات المهمة

| الملف | مسؤوليته |
| --- | --- |
| `schemas.py` | العقد بين الفرق (`ScanReport`, `NormalizedFinding`) |
| `config.py` | الأدوات والـ timeouts والحدود |
| `utils/target_validation.py` | التحقق الإجباري من التارجت |
| `core/scope_guard.py` | التصريح والـ audit |
| `utils/tool_runner.py` | تشغيل الأدوات بأمان |
| `core/orchestrator.py` | التنسيق الكامل للفحص |
| `core/*_scan.py` | محركات الأدوات |
| `adapters/` | توحيد دورة حياة الأدوات |
| `core/normalization.py` | توحيد النتايج |
| `core/dedup.py` | شيل التكرار |
| `reporting/cli_report.py` | تقرير التيرمينال |
| `api/main.py` | REST API |
| `cli.py` | التطبيق التفاعلي |
| `tests/` | 218 اختبار |

---

## 14. نصايح للعرض

1. ابدأ بالمشكلة مش بالكود: "Reconnaissance بيتطلب 11 أداة و11 شكل output".
2. بعدين قول الحل: "ReconX بيديرهم ورا target واحد validated ومصرح بيه".
3. ورّي الـ pipeline: validation -> scope -> orchestration -> tools -> normalization -> dedup -> report.
4. ورّي مثال حقيقي: Nmap port 22 -> NormalizedFinding.
5. كن صريح في الحدود: "الـ Security Module منفّذ ومختبر بـ 218 اختبار. الـ Web والـ AI والـ DB تصميم للنظام الكامل."
6. لو اتحادثت عن الـ AI، قول إنه مقترح وإن وظيفته تحليل وتوصيات بس، مش استبدال الأدوات.
7. اختم بالقيمة: تقرير موحّد وآمن وقابل للتكامل.

> **قاعدة:** أي رقم أو ادعاء بتقوله في المناقشة لازم يكون عارف مصدره من الكود. اللي مش متأكد منه، قول "ده تصميم" أو "ده مش منفّذ في الريبو ده".

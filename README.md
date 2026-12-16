<p align="center"><img src="assets/banner.svg" alt="Python Dependency Health Studio" width="100%"></p>

# 🐍 استوديو صحة تبعيات بايثون | Python Dependency Health Studio

[![Live Demo](https://img.shields.io/badge/Live%20Demo-جرّب%20الآن-0284c7?style=for-the-badge)](https://murtaza-omr.github.io/python-dependency-health-studio/)
[![Python](https://img.shields.io/badge/Python-3.8%2B-3776ab?style=for-the-badge&logo=python&logoColor=white)](dependency_health.py)

**بالعربي:** افحص ملف `requirements.txt` فعلياً ضد PyPI الحي: يكشف الإصدارات القديمة (تأخر تصحيحي/فرعي/رئيسي)، والثغرات المعروفة في إصدارك المثبّت بالضبط (بيانات PyPI/OSV مع إصدار الإصلاح)، والتراخيص، وعمر الإصدار — ثم يولّد ملف ترقية جاهزاً بثلاث استراتيجيات. أدوات مثل Dependabot وSafety منتشرة في أمريكا وأوروبا ونادرة بالعربي؛ هذا الاستوديو يقدّمها بواجهة عربية RTL وإنجليزية، بلوحة تحكم حية ومساعد **صابونة AI** 🔴.

**English:** Check `requirements.txt` for real against live PyPI: outdated pins (patch/minor/major lag), known vulnerabilities in your exact pinned version (PyPI/OSV data with fixed-in versions), licenses and release age — then generate an upgraded requirements file with three strategies. Tools like Dependabot and Safety are everywhere in the US/Europe and rare in Arabic; this studio brings them in Arabic RTL + English, with a live dashboard and the **Sabouna AI** assistant 🔴.

## ▶️ المعاينة الحية | Live preview
https://murtaza-omr.github.io/python-dependency-health-studio/

## 📦 المستودع | Repository
https://github.com/Murtaza-omr/python-dependency-health-studio

## ✨ الميزات الحقيقية | Real features
- **فحص حي ضد PyPI**: بيانات كل حزمة تُجلب فعلياً من `pypi.org` — لا بيانات وهمية ولا نتائج مكتوبة سلفاً.
- **ثغرات الإصدار المثبّت**: من حقل `vulnerabilities` في PyPI (بيانات OSV) مع CVE وإصدار الإصلاح ورابط التفاصيل.
- **لوحة تحكم بارزة**: درجة صحة شفافة الخصومات، مؤشرات، رسم حالات، إصدارات متأخرة، تراخيص — كلها محسوبة من فحصك.
- **محلّل requirements حقيقي**: `==` و`>=` و`~=` والإضافات `[extras]` وعلامات البيئة `;` والمكررات؛ أسطر Git و`-r` تُبلَّغ بصراحة ولا تُفحص زيفاً.
- **ثلاث استراتيجيات ترقية**: آمنة (ضمن نفس الرئيسي، تهرب للثغرات)، الأحدث دائماً، إصلاح الثغرات فقط — مع معاينة ونسخ وتنزيل.
- **تصدير**: requirements مُرقّى + تقرير JSON + CSV، وسجل فحوصات محفوظ على جهازك.
- **سكربت بايثون حقيقي** `dependency_health.py` بمكتبة قياسية فقط، يخرج برمز 1 عند وجود ثغرات و2 عند تعذّر الفحص (مناسب لـCI).
- **صابونة AI** 🔴: كرة حمراء بعينين تتبعان مؤشرك، تجيب عن مشروعك وبيانات فحصك محلياً، والأسئلة العامة من خادم صابونة.
- ثنائي اللغة عربي RTL / English LTR، تصميم زجاجي حديث بأنيميشن خفيف، يعمل على الهاتف.

- **Live PyPI checks**: every package fetched from `pypi.org` — no fake data, no canned results.
- **Pinned-version vulnerabilities**: PyPI `vulnerabilities` (OSV data) with CVE, fixed-in version and details link.
- **Prominent dashboard**: transparent health score, KPIs, status donut, versions-behind and license charts — all computed from your scan.
- **Real requirements parser**: `==`, `>=`, `~=`, `[extras]`, `;` markers, duplicates; Git/`-r` lines reported honestly.
- **Three upgrade strategies**: safe (same major, escapes vulnerabilities), always-latest, vuln-fix only — preview, copy, download.
- **Exports**: upgraded requirements + JSON + CSV reports, scan history kept on your device.
- **Real Python CLI** `dependency_health.py`, stdlib only, exit code 1 on vulnerabilities, 2 when checks cannot complete (CI friendly).
- **Sabouna AI** 🔴: red ball whose eyes follow your pointer; answers project/scan questions locally, general ones via the Sabouna server.
- Bilingual Arabic RTL / English LTR, modern glass design with light animation, phone friendly.

## 🧭 طريقة الاستخدام | How to use
1. افتح رابط المعاينة، والصق محتوى `requirements.txt` (أو ارفع الملف، أو اضغط «مثال حقيقي قديم»).
2. اضغط «افحص الآن ضد PyPI» وتابع التقدّم الحقيقي.
3. راجع لوحة التحكم: درجة الصحة والثغرات والتأخر الرئيسي أولاً.
4. افتح أي حزمة لتفاصيل ثغراتها وإصلاحها.
5. اختر استراتيجية الترقية ونزّل `requirements` المُرقّى، وجرّب مشروعك قبل الاعتماد.

1. Open the live preview and paste your `requirements.txt` (or upload it, or tap the real old example).
2. Press “Scan now against PyPI” and watch real progress.
3. Read the dashboard: health score, vulnerabilities and major lag first.
4. Open any package for its vulnerability details and fix.
5. Pick an upgrade strategy, download the upgraded requirements, and test before committing.

## 🐍 سطر الأوامر | Command line
```bash
python3 dependency_health.py requirements.txt
python3 dependency_health.py requirements.txt --json report.json
python3 dependency_health.py requirements.txt --prereleases
python3 dependency_health.py --sample
```

رموز الخروج: 1 = وُجدت ثغرات معروفة، 2 = خطأ استخدام/قراءة أو حزم تعذّر فحصها، 0 = نظيف.
Exit codes: 1 = known vulnerabilities, 2 = usage/IO error or unchecked packages, 0 = clean.

## 🔐 الخصوصية | Privacy
أسماء الحزم وإصداراتها تُرسل إلى `pypi.org` فقط لجلب بياناتها العامة، وبيانات فحصك لا تغادر جهازك. أسئلة صابونة العامة فقط تذهب لخادم صابونة، وسجل الفحوصات محفوظ على جهازك ويمكن حذفه.
Package names/versions go to `pypi.org` only for public data, and scan data never leaves your device. Only general Sabouna questions go to the Sabouna server; scan history stays on your device and can be deleted.

---
**المبرمج مرتضى · Programmer Mortada** — مشروع من برنامج المشاريع اليومية (10 مشاريع حقيقية كل يوم).
A project from the daily program (10 real projects every day).

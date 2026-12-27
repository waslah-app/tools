# فرز إنذارات CodeQL — `waslah-app/tools` (2026-12-26)

**المصدر:** ملاحظة المراجع المستقلّ R3-S1 (فرز كل إنذار مفتوح بعد قراءة الشيفرة).
**اللقطة:** `GET /repos/waslah-app/tools/code-scanning/alerts?state=open` مقروء 2026-12-26 — 8 إنذارًا مفتوحًا (4 عالٍ، 4 متوسط) على `main` عند `07df53e3c5e62ac506796a67fda27399cdffb0e7`.
**الإعداد:** CodeQL بحزمة `security-extended` ووضع البناء `none` (انظر `docs/governance/CODE_SCANNING.md`).

## المنهج

- قُرئت الشيفرة عند كل موقع إنذار (الملف والسطر وسياقه ومصدر القيمة) قبل الحكم؛ لا حكم من اسم القاعدة وحده.
- **حقيقي**: الضعف قائم في شيفرة تُشحن أو تُشغَّل في CI/التشغيل، ولو منخفض الخطورة. يُصلح بـPR صغير مع اختبار، ويُغلق الإنذار آليًا بالتحليل التالي على `main`.
- **إيجابي كاذب**: المسار الذي افترضته القاعدة غير ممكن هنا (المدخل موثوق، أو الوجهة ثابتة، أو السلوك مقصود وفشله آمن).
- **شيفرة اختبار فقط**: الموقع في اختبار أو محاكٍ أو اختبار ذاتي لا يُشحن.
- لم يُرفض (dismiss) أي إنذار في هذا العمل؛ الإيجابي الكاذب يبقى مفتوحًا حتى يقرّر المالك. هذا الفرز لا يعني اكتمال المراجعة الأمنية.

## الملخّص

| الحكم | العدد |
| --- | --- |
| حقيقي | 2 |
| إيجابي كاذب | 4 |
| شيفرة اختبار فقط | 2 |
| **المجموع** | **8** |

| القاعدة | حقيقي | إيجابي كاذب | اختبار فقط |
| --- | --- | --- | --- |
| `js/bad-code-sanitization` | 0 | 0 | 1 |
| `js/file-access-to-http` | 0 | 1 | 0 |
| `js/file-system-race` | 1 | 1 | 0 |
| `js/incomplete-sanitization` | 0 | 0 | 1 |
| `js/indirect-command-line-injection` | 0 | 2 | 0 |
| `py/overly-permissive-file` | 1 | 0 | 0 |

## خطة الإصلاح

- `js/file-system-race` (#4): `sha256FileCached` يقرأ ويأخذ `fstat` من واصف واحد.
- `py/overly-permissive-file` (#8): `agent.py` بمالك `root:TOOL_GID` وصلاحية `0o550`.

## الإنذارات

| # | القاعدة | الموقع | الحكم | المبرّر |
| --- | --- | --- | --- | --- |
| [1](https://github.com/waslah-app/tools/security/code-scanning/1) | `js/incomplete-sanitization` | `tests/runner-firecracker-results.test.ts:262` | شيفرة اختبار فقط | ملف اختبار `tests/runner-firecracker-results.test.ts`؛ الاستبدال على نصوص يولّدها الاختبار. |
| [2](https://github.com/waslah-app/tools/security/code-scanning/2) | `js/bad-code-sanitization` | `tests/runner-sandbox.test.ts:92` | شيفرة اختبار فقط | ملف اختبار `tests/runner-sandbox.test.ts`؛ بناء شيفرة لمحاكي العزل داخل الاختبار من قيم ثابتة. |
| [3](https://github.com/waslah-app/tools/security/code-scanning/3) | `js/file-system-race` | `src/evidence-store/fs-destination.ts:188` | إيجابي كاذب | `fs-destination.ts` يفتح ملف فحص الصحّة باسم عشوائي بعلَم `wx` (يفشل إن وُجد) وصلاحية `0600` داخل مجلد `0700` يملكه الخادم؛ لا نافذة استبدال قابلة للاستغلال. |
| [4](https://github.com/waslah-app/tools/security/code-scanning/4) | `js/file-system-race` | `src/runner/vm/firecracker.ts:219` | حقيقي | `sha256FileCached` في `firecracker.ts` يأخذ مفتاح الذاكرة من `statSync` ثم يقرأ بـ`readFileSync` بالمسار؛ استبدال الملف بين الخطوتين يخزّن بصمة ملف مختلف تحت مفتاح القديم. البصمة تدخل في الإسناد (attestation)، فالأثر سلامة. الإصلاح: فتح واصف واحد ثم `fstat` والقراءة منه. |
| [5](https://github.com/waslah-app/tools/security/code-scanning/5) | `js/file-access-to-http` | `src/runner/client.ts:106` | إيجابي كاذب | `client.ts` يرسل إلى عنوان المشغّل الذي يضبطه المشغِّل في الإعداد (ليس مدخل طلب) مع `redirect: 'error'`؛ ما يُقرأ من الملف هو حالة مفتاح الإيقاف الموجّهة عمدًا إلى المشغّل. |
| [6](https://github.com/waslah-app/tools/security/code-scanning/6) | `js/indirect-command-line-injection` | `src/runner/cgroup.ts:93` | إيجابي كاذب | `cgroup.ts` يستدعي `spawn` بمصفوفة وسائط ونصّ `sh -c` ثابت؛ القيم تُمرَّر وسائط موضعية (`"$1"`) لا تُدمج في نصّ الأمر، والبيئة `PATH` فقط. لا حقن. |
| [7](https://github.com/waslah-app/tools/security/code-scanning/7) | `js/indirect-command-line-injection` | `src/runner/vm/firecracker.ts:530` | إيجابي كاذب | `firecracker.ts:530` كذلك: `spawn` بمصفوفة وسائط ونصّ صدفة ثابت، والقيم عبر `"$@"`؛ لا تفسير لها كشيفرة صدفة. |
| [8](https://github.com/waslah-app/tools/security/code-scanning/8) | `py/overly-permissive-file` | `guest/rootfs/agent.py:337` | حقيقي | `guest/rootfs/agent.py` يضبط `0o555` (قراءة للجميع) على ملف الوكيل؛ الأداة تعمل بعد خفض الصلاحيات بـ`TOOL_UID/TOOL_GID`، فلا داعي لقراءة الآخرين. منخفض (كشف شيفرة لا أسرار). الإصلاح: مالك `root:TOOL_GID` و`0o550`. |

## تحديث بعد اللقطة (2026-12-27)

**المصدر:** `GET /repos/waslah-app/tools/code-scanning/alerts` مقروء 2026-12-27 على `main` عند `5989182bb31c951276e3c3efa41e749175fcd26b`. جدول اللقطة أعلاه لم يُعدَّل.

| # | الحالة الحية | التغيير | المبرّر |
| --- | --- | --- | --- |
| [3](https://github.com/waslah-app/tools/security/code-scanning/3) | `fixed` | إيجابي كاذب ← **حقيقي (منخفض)** | حجّةُ اللقطة افترضت مجلد `tmp/` بصلاحية `0700`، لكن `mkdir` لا يطبّق `mode` على مجلد موجود، وكان الفحص يعيد القراءة بالمسار بعد الإغلاق. أُصلح في [tools#61](https://github.com/waslah-app/tools/pull/61): واصف واحد، و`ensurePrivateTmp()`. |
| [4](https://github.com/waslah-app/tools/security/code-scanning/4) | `fixed` | حقيقي، بلا تغيير في الحكم | أُصلح في [tools#60](https://github.com/waslah-app/tools/pull/60). |
| [7](https://github.com/waslah-app/tools/security/code-scanning/7) | `open` | الموقع صار `src/runner/vm/firecracker.ts:548` (كان 530) | الحكم نفسه: إيجابي كاذب. |
| [8](https://github.com/waslah-app/tools/security/code-scanning/8) | `open` | حقيقي، وطلب الإصلاح مفتوح | [tools#62](https://github.com/waslah-app/tools/pull/62): `root:TOOL_GID` و`0o550` من واصف واحد. |

**الأعداد الحية:** 8 إنذارات، منها 6 مفتوحة (#1 و#2 و#5 و#6 و#7 و#8) و2 `fixed` (#3 و#4). الأحكام بعد التحديث: 3 حقيقية (#3 و#4 و#8)، و3 إيجابية كاذبة (#5 و#6 و#7)، و2 شيفرة اختبار فقط (#1 و#2). لم يُرفض أي إنذار.

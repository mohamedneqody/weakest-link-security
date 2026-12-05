"""توليد وثيقة المشروع الرسمية بصيغة Microsoft Word (.docx) منسقة بالكامل باللغة العربية (RTL).

تتضمن الوثيقة:
1. صفحة غلاف رسمية ببيانات قابلة للتعديل (اسم الجامعة، الكلية، اسم الطالب، الفرقة، القسم، المسار، الروابط).
2. شرح المشروع من الألف إلى الياء، المشكلة التي يحلها وفائدته المجتمعية، وأوجه تميزه الجذرية.
3. تفصيل المميزات الـ 8 وطبقات الحماية والتأكيد الـ 6.
4. كافة الإثباتات الرياضية والتجريبية والأرقام المقاسة فعلياً (5,000 حالة، نظريات Lean 4 الست، وجداول الأداء).
5. الصور الحية المدمجة للواجهة ومصفوفة التطابق مع معايير إعلان مسابقة جامعة بورسعيد.
"""

from __future__ import annotations

from pathlib import Path
import sys
import docx
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Cm, Inches, Pt, RGBColor

FONT_AR = "Segoe UI"
NAVY_HEX = "0F172A"
BLUE_HEX = "1D4ED8"
GOLD_HEX = "D97706"
EMERALD_HEX = "065F46"
LIGHT_BG_HEX = "F8FAFC"
SOFT_BLUE_HEX = "EFF6FF"
SOFT_GOLD_HEX = "FFFBEB"
BORDER_HEX = "CBD5E1"

NAVY_RGB = RGBColor(0x0F, 0x17, 0x2A)
BLUE_RGB = RGBColor(0x1D, 0x4E, 0xD8)
GOLD_RGB = RGBColor(0xB4, 0x53, 0x09)
MUTED_RGB = RGBColor(0x47, 0x55, 0x69)
WHITE_RGB = RGBColor(0xFF, 0xFF, 0xFF)


def _set_paragraph_rtl(paragraph, align=WD_ALIGN_PARAGRAPH.RIGHT) -> None:
    paragraph.alignment = align
    pPr = paragraph._p.get_or_add_pPr()
    bidi = OxmlElement("w:bidi")
    bidi.set(qn("w:val"), "1")
    pPr.append(bidi)


def _style_run(
    run,
    size_pt: float = 11.5,
    bold: bool = False,
    color: RGBColor = NAVY_RGB,
    font_name: str = FONT_AR,
    is_rtl: bool = True,
) -> None:
    run.bold = bold
    run.font.size = Pt(size_pt)
    run.font.color.rgb = color
    run.font.name = font_name
    rPr = run._r.get_or_add_rPr()
    rFonts = OxmlElement("w:rFonts")
    rFonts.set(qn("w:ascii"), font_name)
    rFonts.set(qn("w:hAnsi"), font_name)
    rFonts.set(qn("w:cs"), font_name)
    rPr.append(rFonts)
    if is_rtl:
        rtl = OxmlElement("w:rtl")
        rtl.set(qn("w:val"), "1")
        rPr.append(rtl)


def add_rtl_heading(doc, text: str, level: int = 1) -> None:
    p = doc.add_paragraph()
    _set_paragraph_rtl(p, WD_ALIGN_PARAGRAPH.RIGHT)
    p.paragraph_format.space_before = Pt(14 if level == 1 else 10)
    p.paragraph_format.space_after = Pt(6)
    p.paragraph_format.keep_with_next = True

    if level == 1:
        # شريط سفلي أنيق للعناوين الرئيسية
        pPr = p._p.get_or_add_pPr()
        pBdr = parse_xml(
            f'<w:pBdr {nsdecls("w")}>'
            f'<w:bottom w:val="single" w:sz="12" w:space="4" w:color="{BLUE_HEX}"/>'
            f"</w:pBdr>"
        )
        pPr.append(pBdr)
        r = p.add_run(text)
        _style_run(r, size_pt=16, bold=True, color=NAVY_RGB)
    elif level == 2:
        r = p.add_run(text)
        _style_run(r, size_pt=13.5, bold=True, color=BLUE_RGB)
    else:
        r = p.add_run(text)
        _style_run(r, size_pt=12, bold=True, color=GOLD_RGB)


def add_rtl_p(
    doc,
    text: str,
    bold_prefix: str = "",
    size_pt: float = 11.5,
    space_after: float = 6,
    align=WD_ALIGN_PARAGRAPH.RIGHT,
    color: RGBColor = NAVY_RGB,
) -> None:
    p = doc.add_paragraph()
    _set_paragraph_rtl(p, align)
    p.paragraph_format.line_spacing = 1.35
    p.paragraph_format.space_after = Pt(space_after)
    if bold_prefix:
        r_pre = p.add_run(bold_prefix)
        _style_run(r_pre, size_pt=size_pt, bold=True, color=NAVY_RGB)
    if text:
        r_txt = p.add_run(text)
        _style_run(r_txt, size_pt=size_pt, bold=False, color=color)


def add_bullet(doc, bold_lead: str, body: str) -> None:
    p = doc.add_paragraph()
    _set_paragraph_rtl(p, WD_ALIGN_PARAGRAPH.RIGHT)
    p.paragraph_format.line_spacing = 1.3
    p.paragraph_format.space_after = Pt(4)
    p.paragraph_format.right_indent = Cm(0.5)
    r_dot = p.add_run("▪ ")
    _style_run(r_dot, size_pt=11.5, bold=True, color=BLUE_RGB)
    if bold_lead:
        r_b = p.add_run(bold_lead + " ")
        _style_run(r_b, size_pt=11.5, bold=True, color=NAVY_RGB)
    r_t = p.add_run(body)
    _style_run(r_t, size_pt=11.5, bold=False, color=NAVY_RGB)


def add_callout_box(doc, title: str, body: str, bg_hex: str = SOFT_BLUE_HEX, border_hex: str = BLUE_HEX) -> None:
    tbl = doc.add_table(rows=1, cols=1)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tblPr = tbl._tbl.tblPr
    tblPr.append(parse_xml(f'<w:bidiVisual {nsdecls("w")}/>'))
    cell = tbl.cell(0, 0)
    tcPr = cell._tc.get_or_add_tcPr()
    tcPr.append(parse_xml(f'<w:shd {nsdecls("w")} w:fill="{bg_hex}"/>'))
    tcPr.append(
        parse_xml(
            f'<w:tcBorders {nsdecls("w")}>'
            f'<w:right w:val="single" w:sz="24" w:space="0" w:color="{border_hex}"/>'
            f'<w:top w:val="single" w:sz="4" w:space="0" w:color="{BORDER_HEX}"/>'
            f'<w:bottom w:val="single" w:sz="4" w:space="0" w:color="{BORDER_HEX}"/>'
            f'<w:left w:val="single" w:sz="4" w:space="0" w:color="{BORDER_HEX}"/>'
            f"</w:tcBorders>"
        )
    )
    tcPr.append(
        parse_xml(
            f'<w:tcMar {nsdecls("w")}>'
            '<w:top w:w="140" w:type="dxa"/><w:bottom w:w="140" w:type="dxa"/>'
            '<w:right w:w="200" w:type="dxa"/><w:left w:w="200" w:type="dxa"/>'
            "</w:tcMar>"
        )
    )
    p = cell.paragraphs[0]
    _set_paragraph_rtl(p, WD_ALIGN_PARAGRAPH.RIGHT)
    p.paragraph_format.line_spacing = 1.35
    r1 = p.add_run(title + "\n")
    _style_run(r1, size_pt=11.5, bold=True, color=NAVY_RGB)
    r2 = p.add_run(body)
    _style_run(r2, size_pt=11, bold=False, color=NAVY_RGB)
    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_after = Pt(4)


def add_styled_rtl_table(
    doc,
    headers: list[str],
    rows: list[list[str]],
    header_bg: str = NAVY_HEX,
    bold_first_col: bool = True,
) -> None:
    tbl = doc.add_table(rows=len(rows) + 1, cols=len(headers))
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tblPr = tbl._tbl.tblPr
    tblPr.append(parse_xml(f'<w:bidiVisual {nsdecls("w")}/>'))
    tblPr.append(
        parse_xml(
            f'<w:tblBorders {nsdecls("w")}>'
            f'<w:top w:val="single" w:sz="6" w:space="0" w:color="{BORDER_HEX}"/>'
            f'<w:bottom w:val="single" w:sz="6" w:space="0" w:color="{BORDER_HEX}"/>'
            f'<w:left w:val="single" w:sz="6" w:space="0" w:color="{BORDER_HEX}"/>'
            f'<w:right w:val="single" w:sz="6" w:space="0" w:color="{BORDER_HEX}"/>'
            f'<w:insideH w:val="single" w:sz="4" w:space="0" w:color="{BORDER_HEX}"/>'
            f'<w:insideV w:val="single" w:sz="4" w:space="0" w:color="{BORDER_HEX}"/>'
            f"</w:tblBorders>"
        )
    )

    # صف الرأس
    for c_idx, h_text in enumerate(headers):
        cell = tbl.cell(0, c_idx)
        cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        tcPr = cell._tc.get_or_add_tcPr()
        tcPr.append(parse_xml(f'<w:shd {nsdecls("w")} w:fill="{header_bg}"/>'))
        tcPr.append(
            parse_xml(
                f'<w:tcMar {nsdecls("w")}>'
                '<w:top w:w="110" w:type="dxa"/><w:bottom w:w="110" w:type="dxa"/>'
                '<w:right w:w="140" w:type="dxa"/><w:left w:w="140" w:type="dxa"/>'
                "</w:tcMar>"
            )
        )
        p = cell.paragraphs[0]
        _set_paragraph_rtl(p, WD_ALIGN_PARAGRAPH.CENTER)
        r = p.add_run(h_text)
        _style_run(r, size_pt=11, bold=True, color=WHITE_RGB)

    # الصفوف
    for r_idx, row_vals in enumerate(rows, start=1):
        bg = LIGHT_BG_HEX if (r_idx % 2 == 0) else "FFFFFF"
        for c_idx, val in enumerate(row_vals):
            cell = tbl.cell(r_idx, c_idx)
            cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            tcPr = cell._tc.get_or_add_tcPr()
            tcPr.append(parse_xml(f'<w:shd {nsdecls("w")} w:fill="{bg}"/>'))
            tcPr.append(
                parse_xml(
                    f'<w:tcMar {nsdecls("w")}>'
                    '<w:top w:w="95" w:type="dxa"/><w:bottom w:w="95" w:type="dxa"/>'
                    '<w:right w:w="140" w:type="dxa"/><w:left w:w="140" w:type="dxa"/>'
                    "</w:tcMar>"
                )
            )
            p = cell.paragraphs[0]
            _set_paragraph_rtl(p, WD_ALIGN_PARAGRAPH.RIGHT)
            p.paragraph_format.line_spacing = 1.25
            r = p.add_run(val)
            _style_run(
                r,
                size_pt=10.5,
                bold=(bold_first_col and c_idx == 0),
                color=NAVY_RGB,
            )

    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_after = Pt(6)


def add_screenshot_if_exists(doc, img_path: Path, caption_ar: str) -> None:
    if not img_path.is_file():
        return
    p_img = doc.add_paragraph()
    p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run_img = p_img.add_run()
    run_img.add_picture(str(img_path), width=Inches(6.2))

    p_cap = doc.add_paragraph()
    _set_paragraph_rtl(p_cap, WD_ALIGN_PARAGRAPH.CENTER)
    p_cap.paragraph_format.space_after = Pt(10)
    r_cap = p_cap.add_run(caption_ar)
    _style_run(r_cap, size_pt=10, bold=True, color=MUTED_RGB)


def build_document(output_path: Path, img_2026: Path, img_mincut: Path) -> None:
    doc = docx.Document()

    # ضبط الهوامش واتجاه القسم من اليمين إلى اليسار
    for sec in doc.sections:
        sec.top_margin = Cm(2.0)
        sec.bottom_margin = Cm(2.0)
        sec.right_margin = Cm(2.1)
        sec.left_margin = Cm(2.1)
        sectPr = sec._sectPr
        sectPr.append(parse_xml(f'<w:bidi {nsdecls("w")}/>'))

    # ==================== 1. صفحة الغلاف وبطاقة بيانات الطالب ====================
    add_rtl_p(
        doc,
        "جامعة بورسعيد",
        size_pt=14,
        align=WD_ALIGN_PARAGRAPH.CENTER,
        color=NAVY_RGB,
        space_after=2,
    )
    add_rtl_p(
        doc,
        "كلية تكنولوجيا الإدارة ونظم المعلومات (M.T.I.S)",
        size_pt=13.5,
        bold_prefix="",
        align=WD_ALIGN_PARAGRAPH.CENTER,
        color=GOLD_RGB,
        space_after=14,
    )

    p_title = doc.add_paragraph()
    _set_paragraph_rtl(p_title, WD_ALIGN_PARAGRAPH.CENTER)
    p_title.paragraph_format.space_before = Pt(10)
    p_title.paragraph_format.space_after = Pt(6)
    rt = p_title.add_run("مشروع «الحلقة الأضعف | Weakest Link»")
    _style_run(rt, size_pt=24, bold=True, color=BLUE_RGB)

    add_rtl_p(
        doc,
        "منظومة التحليل الرياضي والتأمين الموثّق لشبكات استرداد الحسابات الشخصية\n"
        "ومواكبة معيار مفاتيح المرور اللاباسووردية (Passkeys / FIDO2) والتصيّد الوسيط الحديث (AiTM)",
        size_pt=12.5,
        align=WD_ALIGN_PARAGRAPH.CENTER,
        color=NAVY_RGB,
        space_after=16,
    )

    add_callout_box(
        doc,
        "الموضوع المشارك به في المسابقة:",
        "الموضوع الثالث: تطبيقات الأدوات الخدمية والأمن الرقمي (Security Tools)\n"
        "الالتزام الكامل بمبدأ عدم لمس الأسرار (Zero-Secret Policy): تعمل الأداة محلياً 100% وعبر استضافة ويب حية دون طلب أو تخزين أي كلمة مرور حقيقية.",
        bg_hex=SOFT_GOLD_HEX,
        border_hex=GOLD_HEX,
    )

    add_rtl_p(
        doc,
        "",
        bold_prefix="بطاقة البيانات التعريفية للمشروع والطالب:",
        size_pt=11.5,
        space_after=6,
    )

    student_info_rows = [
        ["إعداد الطالب", "محمد ياسر سعد نقودي"],
        ["الجامعة", "جامعة بورسعيد (Port Said University)"],
        ["الكلية", "كلية تكنولوجيا الإدارة ونظم المعلومات (M.T.I.S)"],
        ["الفرقة", "الرابعة"],
        ["القسم", "BIS"],
        ["مسار المسابقة", "الموضوع الثالث: تطبيقات الأدوات الخدمية والأمن الرقمي (Security Tools)"],
        ["رابط المستودع (GitHub)", "https://github.com/mohamedneqody/weakest-link-security"],
        ["رابط العرض الحي (GitHub Pages)", "https://mohamedneqody.github.io/weakest-link-security/"],
        ["تاريخ التسليم", "ديسمبر 2026م — قسم رعاية الشباب بالكلية"],
    ]
    add_styled_rtl_table(
        doc,
        headers=["البيان", "التفاصيل"],
        rows=student_info_rows,
        header_bg=NAVY_HEX,
        bold_first_col=True,
    )

    doc.add_page_break()

    # ==================== 2. المشكلة الواقعية وفائدة المشروع ====================
    add_rtl_heading(doc, "أولاً: المشكلة الحقيقية التي يحلها المشروع وما فائدته للمستخدم والمجتمع", level=1)

    add_rtl_p(
        doc,
        "يركز معظم المستخدمين — ومعظم برامج الحماية التقليدية — على سؤال واحد ضيق: «هل كلمة مرور هذا الحساب قوية أم ضعيفة؟». "
        "لكن الواقع الأمني الحديث يثبت أن أخطر حالات الاختراق الكارثي للأفراد والطلاب والمحاسبين لا تحدث بكسر كلمة المرور الصعبة مباشرةً، "
        "بل عبر ما يُعرف علمياً بـ «تأثير الدومينو في استرداد الحسابات» (Account Recovery Cascade).",
    )

    add_rtl_heading(doc, "1. ما هي المشكلة تحديداً؟ (تأثير الدومينو الرقمي)", level=2)
    add_bullet(
        doc,
        "ترابط الحسابات كالسلسلة:",
        "يربط المستخدم شريحة هاتفه المحمول ببريده الإلكتروني الأساسي (مثل Gmail)، ويربط البريد الأساسي بحسابات التواصل الاجتماعي، المحفظة البنكية/إنستاباي، البريد الجامعي، والتخزين السحابي عبر خيار «نسيت كلمة المرور».",
    )
    add_bullet(
        doc,
        "انهيار المنظومة من أضعف حلقة:",
        "إذا تُركت شريحة الهاتف بدون رمز قفل (SIM PIN) وسُرق الهاتف، أو تُرك حساب بريد ثانوي بكلمة مرور مكررة بدون مصادقة ثنائية، يستطيع المهاجم إعادة تعيين كلمات المرور تباعاً وإسقاط الحسابات القوية واحداً تلو الآخر في دقائق دون الحاجة لتخمين كلماتها الصعبة!",
    )
    add_bullet(
        doc,
        "ثغرة التصيّد الوسيط العكسي الحديثة لعام 2026 (AiTM Phishing):",
        "حتى الحسابات المحمية برموز المصادقة المؤقتة ذات الـ 6 أرقام (SMS أو تطبيقات OTP) أصبحت اليوم عُرضة لوكلاء التصيّد الوسيط العكسي الذين يعترضون الرمز المؤقت وجلسة الدخول حياً، ما لم يُحصّن الحساب بمفتاح مرور مرتبط رياضياً بالنطاق (Passkey / FIDO2).",
    )
    add_bullet(
        doc,
        "مشكلة ضيق الوقت وحيرة المستخدم:",
        "المستخدم العادي يملك 10 أو 15 حساباً ولا يعرف من أين يبدأ، ولو أمامه 10 دقائق فقط الآن لا يعرف أي خطوتين أو ثلاث تحميه من أكبر قدر من الضرر.",
    )

    add_rtl_heading(doc, "2. ما الفائدة العملية المباشرة التي يقدمها «الحلقة الأضعف»؟", level=2)
    add_bullet(
        doc,
        "تشخيص فوري بصري يفهمه غير المتخصص:",
        "يرسم للمستخدم خريطة حساباته تلقائياً من إجابات بسيطة، ويخبره بلغة مباشرة: «لو حساب X اتخطف، يقع معاه 9 حسابات أخرى»، مع محاكاة حية لسقوط الدومينو خطوة بخطوة.",
    )
    add_bullet(
        doc,
        "أفضل خطة حماية ممكنة في حدود وقتك المتاح:",
        "بدلاً من نصائح عامة مطوّلة، يحدد المستخدم وقته المتاح (مثلاً 10 دقائق)، فيحسب المحرك الرياضي أمثل توليفة إجراءات تخفّض عدد الحسابات المعرّضة للسقوط إلى الحد الأدنى الممكن.",
    )
    add_bullet(
        doc,
        "عزل الحسابات المالية والسيادية (مثل المحفظة البنكية):",
        "يكشف مسارات الالتفاف الخلفية التي قد تصل لحسابك المالي المحصّن، ويحسب أرخص «جدار عزل رياضي» يفصل الحساب المالي عزلاً تاماً (صفر مسارات وصول).",
    )
    add_bullet(
        doc,
        "أمان تام للمستخدم (Zero-Secret Policy):",
        "الأداة لا تطلب ولا تحفظ ولا ترسل أي كلمة مرور حقيقية أو أكواد استرداد، مما يجعل استخدامها آمناً بنسبة 100% لأي طالب أو موظف.",
    )

    # ==================== 3. لماذا المشروع مختلف جذرياً؟ ====================
    add_rtl_heading(doc, "ثانياً: لماذا يختلف «الحلقة الأضعف» جذرياً عن المشاريع والأدوات التقليدية؟", level=1)

    diff_rows = [
        [
            "زاوية المعالجة الأمنية",
            "تفحص كلمة مرور منفردة أو تشفر نصاً بمعزل عن باقي حسابات المستخدم.",
            "تحلل شبكة استرداد الحسابات كاملةً كجراف موجه وتدمج فحص وتوليد كلمات المرور والتشفير ومفاتيح Passkeys في سياق واحد مترابط.",
        ],
        [
            "الخوارزمية الرياضية",
            "شروط سطحية (طول > 8) أو جمع خطي ساذج يفشل عند وجود مسارات استرداد متوازية.",
            "تصغير معجمي دقيق عبر Branch-and-Bound على الإغلاق المتعدي، وعزل الحسابات بنظرية التدفق الأقصى والقطع الأدنى (Edmonds-Karp Min-Cut).",
        ],
        [
            "الصدق العلمي للأرقام",
            "نسب مئوية تقديرية مخترعة لا يمكن الدفاع عن مصدرها علمياً.",
            "تطابق تام 100% بين الرقم المعروض للمستخدم ودالة الهدف المحسّنة (عدد الحسابات المعرّضة للسقوط بدون تكرار).",
        ],
        [
            "البرهان والتحقق من الصحة",
            "لا يوجد تحقق مستقل من صحة منطق البرنامج.",
            "طبقتا تحقق: (1) نواة برهان رسمي مترجمة بـ Lean 4.36.0 (10 نظريات، 0 sorry)، و(2) متحقق مرجعي مستقل بـ Warshall على 5,000 حالة عشوائية.",
        ],
        [
            "مواكبة تقنيات 2026",
            "تتوقف عند كلمات المرور التقليدية.",
            "تدعم نموذج تهديد التصيّد الوسيط الحديث (AiTM) ومختبر مفاتيح المرور البيومترية الحية (Passkeys / FIDO2 WebAuthn) وتقارير SARIF 2.1.0.",
        ],
        [
            "سهولة الوصول والتشغيل",
            "تتطلب إعداد بيئة برمجية معقدة قد تتعطل على أجهزة التحكيم.",
            "معمارية مزدوجة: تعمل حيةً على الإنترنت عبر GitHub Pages بضغطة رابط من أي هاتف/متصفح، وتعمل محلياً عبر run.bat وحزمة WeakestLink.exe المستقلة.",
        ],
    ]
    add_styled_rtl_table(
        doc,
        headers=["وجه المقارنة", "الأدوات والمشاريع الطلابية التقليدية", "مشروع «الحلقة الأضعف | Weakest Link»"],
        rows=diff_rows,
    )

    # ==================== 4. شرح المشروع من الألف إلى الياء والمميزات ====================
    add_rtl_heading(doc, "ثالثاً: شرح المشروع من الألف إلى الياء، دورة العمل، وكافة المميزات التفصيلية", level=1)

    add_rtl_heading(doc, "أ. كيف يعمل النظام خطوة بخطوة من الألف إلى الياء؟ (رحلة المستخدم والبيانات)", level=2)
    lifecycle_steps = [
        (
            "المرحلة (أ) — التشغيل الفوري محلياً أو عبر المتصفح بدون أي حساب أو أسرار:",
            "يفتح المستخدم الأداة إما مباشرة عبر رابط GitHub Pages من هاتفه أو حاسوبه، أو محلياً عبر run.bat / WeakestLink.exe على عنوان 127.0.0.1 دون إرسال بايت واحد لأي خادم خارجي.",
        ),
        (
            "المرحلة (ب) — إدخال الحسابات باستبيان موضوعي أو اختيار سيناريو جاهز بضغطة زر:",
            "بدلاً من رسم أسهم معقدة، يختار المستخدم سيناريو جاهزاً (مثل سيناريو الطالب الجامعي من 10 حسابات) أو يضيف حساباته عبر نموذج مبسّط يحدد فيه حالة كلمة المرور، نوع المصادقة الثنائية (غير مفعلة / SMS / تطبيق OTP / مفتاح Passkey)، وخانات اختيار «يُسترد عن طريق: ...».",
        ),
        (
            "المرحلة (ج) — بناء الجراف الموجه تلقائياً وتشخيص المخاطر ودورات القفل:",
            "يبني المحرك فوراً الجراف الموجه G = (V, E)، ويحسب الإغلاق المتعدي بالبتات (Bitmask BFS) لتحديد نقاط الدخول المكشوفة وحجم الانفجار لكل عقدة، ويرصد دورات الاسترداد المتبادلة عبر خوارزمية Tarjan's SCC لكشف خطر القفل المتبادل الدائم (Mutual Lockout).",
        ),
        (
            "المرحلة (د) — المحاكاة البصرية لسقوط الدومينو وكشف مسارات المهاجم:",
            "يعرض النظام خريطة بصرية تفاعلية من اليمين إلى اليسار تتيح محاكاة سقوط الحسابات موجةً تلو موجة (Wavefront Cascade)، وتفعيل وضع تهديد 2026 (AiTM Phishing)، وتحديد أي حساب مالي سيادي لكشف أقصر مسار التفاف خلفي نحوه.",
        ),
        (
            "المرحلة (هـ) — التحسين الرياضي الدقيق لخطة الدفاع وعزل الحساب السيادي:",
            "يحدد المستخدم وقته المتاح بالدقائق، فيولّد الكتالوج الإجراءات الممكنة ويحسب مُحسّن التفريع والتحديد (Exact Branch-and-Bound) أفضل خطة ممكنة رياضياً، كما يحسب خوارزمية Edmonds-Karp Min-Cut أرخص جدار عزل تام للحساب المالي، مع ختم الخطة ببصمة برهان Lean 4.36.0.",
        ),
        (
            "المرحلة (و) — التنفيذ العملي، التشفير الآمن، وتصدير التقارير الموثّقة:",
            "ينفذ المستخدم الخطوات الموصى بها مستعيناً بمولّد وفاحص كلمات المرور ومختبر Passkey الحي (WebAuthn)، ثم يحفظ خريطته محلياً بتشفير موثّق AES-256-GCM أو يصدّر تقريراً تنفيذياً مطبوعاً موقّعاً بـ SHA-256 أو ملف فحص قياسي بصيغة OASIS SARIF 2.1.0.",
        ),
    ]
    for step_lead, step_body in lifecycle_steps:
        add_bullet(doc, step_lead, step_body)

    add_rtl_heading(doc, "ب. المميزات الثماني التفصيلية للمشروع:", level=2)

    features = [
        (
            "1. الاستبيان الأمني الموضوعي وبناء الجراف تلقائياً بدون رسم يدوي:",
            "لا يُرهق البرنامج المستخدم برسم أسهم أو تقدير نسب خطورة ذاتية؛ بل يسأل لكل حساب رقمي سؤالين موضوعيين (هل كلمة المرور مكررة/ضعيفة؟ وما نوع المصادقة الثنائية المفعلة: غير مفعلة / SMS / تطبيق مصادقة OTP / مفتاح مرور Passkey؟)، ولشريحة الهاتف يسأل عن تفعيل (SIM PIN) وحماية إشعارات شاشة القفل، ثم يختار المستخدم من خانات اختيار بسيطة «يُسترد هذا الحساب عن طريق: ...»، فيبني المحرك الحواف الموجهة ويرتب طبقات الخريطة البصرية تلقائياً من اليمين إلى اليسار.",
        ),
        (
            "2. محاكاة «سقوط الدومينو» التفاعلية قبل وبعد الخطة (BFS Wavefront Cascade):",
            "عند اختيار أي حساب والضغط على «حاكِ اختراق هذا الحساب»، يُقسّم المحرك انتشار الاختراق إلى موجات متتابعة زمنياً (الموجة 1، الموجة 2...) ويلوّن الحسابات الساقطة والأسهم الناقلة للاختراق خطوة بخطوة. وعند التبديل إلى «معاينة الأثر بعد الخطة»، تظهر حواف الاسترداد الملغاة كخطوط متقطعة بعلامة (✂ مقطوع) ويرى المستخدم بصرياً توقف سقوط الدومينو.",
        ),
        (
            "3. كاشف «دورات الاسترداد المتبادلة» وخطر القفل الدائم (Tarjan's SCC):",
            "يرصد البرنامج تلقائياً المكوّنات المترابطة بقوة (|C| >= 2) مثل بريدين يسترد كلٌّ منهما الآخر، ويطلق تنبيهاً مزدوجاً دقيقاً: (أ) تحذير أمني مؤكد بأن اختراق أي حساب في الدورة يسقط جميع أعضائها معاً، و(ب) تحذير تشغيلي مشروط بغياب أي مسترد خارجي وارد للدورة ينبّه لخطر القفل المتبادل (Mutual Lockout) عند فقدان الوصول لحسابات الدورة في وقت واحد.",
        ),
        (
            "4. مُحسّن خطة الدفاع المعجمي بمهلة زمنية صريحة (Exact Branch-and-Bound):",
            "بمجرد تحريك شريط «وقتك المتاح الآن» (من 3 إلى 40 دقيقة)، يولّد الكتالوج الإجراءات الممكنة بأزمنتها التقديرية، ويطبق خوارزمية التفريع والتحديد لتصغير الثلاثية المعجمية: (عدد الحسابات المعرّضة للسقوط بدون تكرار، ثم أقصى انفجار منفرد عبر كل الحسابات كدفاع بعمق، ثم إجمالي الدقائق المستهلكة لمنع هدر الوقت)، مع عرض سبب اختيار كل خطوة بوضوح.",
        ),
        (
            "5. وضع «عقل المهاجم وعزل الحساب السيادي» (Red-Team Kill-Chain & Edmonds-Karp Min-Cut):",
            "عند اختيار حساب عالي الحساسية (مثل المحفظة البنكية / إنستاباي)، يكشف المحرك أقصر مسار التفاف خلفي يستطيع المهاجم سلوكه من أضعف ثغرة مكشوفة في الشبكة وصولاً لهذا الحساب، ويحدد نقاط الاختناق الحاكمة (Chokepoints)، ثم يبني شبكة تدفق موجهة ويطبق خوارزمية Edmonds-Karp لإيجاد أصغر قطع (Minimum Cut) يعزل الحساب المستهدف بنسبة 100% بأقل دقائق ممكنة.",
        ),
        (
            "6. نموذج تهديد التصيّد الوسيط العكسي لعام 2026 (AiTM) ومختبر Passkey الحي (WebAuthn):",
            "يتيح شريط التهديد التبديل إلى وضع تهديد 2026 المتقدم لبيان كيف تتعرض الحسابات المعتمدة على OTP للتصيّد الحي وكيف تحميها مفاتيح المرور (Passkeys / FIDO2). كما يضم البرنامج مختبراً تفاعلياً حياً يستدعي واجهة WebAuthn القياسية بالمتصفح لإنشاء ومصادقة مفتاح مرور تشفيري حقيقي (ECDSA P-256) عبر بصمة الجهاز (Windows Hello)، ومحاكاة طلب توقيع من نطاق تصيّد مزيف لإثبات إحباطه رياضياً بواسطة المتصفح.",
        ),
        (
            "7. مولّد وفاحص كلمات المرور الهيكلي، فحص التسريبات HIBP، والتشفير الهجين ما بعد الكم (ML-KEM-768 + AES-256-GCM) وبطاقة طوارئ شامير QR:",
            "يضم مولّداً عشوائياً آمناً تشفيرياً (secrets / WebCrypto) لكلمات وعبارات المرور مع مسح تلقائي للحافظة بعد 15 ثانية، وفاحصاً علمياً يحسب الحد النظري الأعلى للتوليد المنتظم L * log2(|Sigma|) وتقدير log2(Guesses) بالبرمجة الديناميكية، مع فحص التسريبات الحقيقي عبر HIBP k-Anonymity (بإرسال أول 5 أحرف فقط من SHA-1)، إلى جانب تشفير النصوص الهجين المقاوم للحوسبة الكمية (NIST FIPS 203 ML-KEM-768 + AES-256-GCM) وتجزئة شامير GF(256) المزوّدة برموز QR وبطاقة طوارئ قابلة للطباعة على ورق A4.",
        ),
        (
            "8. المستشار السيادي المانع للهلوسة وتصدير التقارير القياسية (SHA-256 Report & OASIS SARIF 2.1.0):",
            "يولّد ملخصاً عربياً استشارياً محكوماً بجدار منع هلوسة الأرقام (Numeric Hallucination Firewall) مع دعم اختياري لنموذج Ollama المحلي على 127.0.0.1:11434 دون أي اتصال سحابي، ويوفر تصدير بطاقة خطوات العمل، والتقرير التنفيذي الموثّق للطباعة (A4 PDF)، وملف معيار الأمن العالمي OASIS SARIF 2.1.0 المتوافق مع أدوات فحص GitHub.",
        ),
    ]
    for title_f, body_f in features:
        add_rtl_heading(doc, title_f, level=3)
        add_rtl_p(doc, body_f)

    add_rtl_heading(doc, "ج. الهيكلة البرمجية النظيفة للمشروع من الداخل (Clean Architecture):", level=2)
    arch_rows = [
        ["src/core/graph_model.py", "تمثيل الجراف الموجه، قواعد الاستبيان الموضوعي، نموذج تهديد AiTM، حساب الوصول بـ Bitmask BFS، موجات سقوط الدومينو، وكشف الدورات بـ Tarjan SCC."],
        ["src/core/action_catalog.py", "كتالوج الإجراءات الأمنية الخمسة بأزمنتها التقديرية الصريحة وتطبيق التعديلات بطريقة غير متحولة (Immutable Graph State)."],
        ["src/core/optimizer_bnb.py", "مُحسّن التفريع والتحديد الدقيق (Exact Branch-and-Bound) للثلاثية المعجمية مع التقليم الرياضي الآمن، المهلة الزمنية الصريحة، وتفسير سبب كل خطوة."],
        ["src/core/target_shield.py", "محرك عقل المهاجم لاكتشاف مسارات الالتفاف الخلفية ونقاط الاختناق، وعزل الحساب السيادي بخوارزمية التدفق الأقصى والقطع الأدنى (Edmonds-Karp Min-Cut)."],
        ["src/core/independent_verifier.py", "المُتحقق المرجعي المستقل بدون أي كود مشترك عبر مصفوفات بوليانية و Floyd-Warshall، ومقارنة الأداء ضد 0-1 Knapsack."],
        ["src/core/password_tools.py", "مولّد كلمات وعبارات مرور عشوائي آمن تشفيرياً (CSPRNG)، وفاحص هيكلي بالبرمجة الديناميكية على داغ الأنماط لحساب log2(Guesses)."],
        ["src/core/pqc_mlkem768.py + crypto_box.py + shamir_sss.py", "تشفير هجين مقاوم للحوسبة الكمية (NIST FIPS 203 ML-KEM-768 + AES-256-GCM مع 600,000 دورة PBKDF2)، وتجزئة شامير GF(256) مع بطاقة طوارئ QR وحارس منع الأسرار."],
        ["src/core/ai_hybrid_detector.py + trained_ml_weights.json", "نموذج انحدار لوجستي مُدرّب محلياً على 2,400 عينة بأوزان مضغوطة (دقة اختبار 99.6% لكلمات المرور و100.0% لكشف التصيّد، مع تكامل MiniLM/BERT ONNX بالمتصفح)."],
        ["lean_kernel/ + lean_bridge.py", "نواة البراهين الرياضية الرسمية المكتوبة والمترجمة بلغة Lean 4.36.0 (12 نظرية، 0 sorry) وجسر التحقق التنفيذي المختوم بـ SHA-256."],
        ["src/core/sovereign_advisor.py + audit_exporter.py", "المستشار السيادي المحكوم بجدار منع الهلوسة الرقمية، ومصدّر التقارير الموثّقة (A4 HTML/PDF + OASIS SARIF 2.1.0)."],
        ["src/ui/ + docs/", "خادم الواجهة المحلي المقيد على 127.0.0.1، والنسخة المتزامنة الكاملة (client_engine.js + WebCrypto + WebAuthn) العاملة مباشرة على GitHub Pages."],
    ]
    add_styled_rtl_table(
        doc,
        headers=["الوحدة البرمجية / المسار", "المسؤولية الهندسية الدقيقة"],
        rows=arch_rows,
    )

    add_screenshot_if_exists(
        doc,
        img_2026,
        "شكل (1): الواجهة الفاتحة المحسنة بخانة الإدخال المكبّرة، شريط سير العمليات، المعادلات الرياضية المنسقة، وتوليد الكلمة القوية.",
    )
    add_screenshot_if_exists(
        doc,
        img_mincut,
        "شكل (2): براهين Lean 4 (12 نظرية، 0 sorry) ومختبر الذكاء الاصطناعي الهجين المحلي مع نموذج MiniLM/BERT ONNX على GitHub Pages.",
    )

    # ==================== 5. طبقات الحماية والتأكيد ====================
    add_rtl_heading(doc, "رابعاً: طبقات الحماية والتأكيد المطبقة في بنية المشروع (6 طبقات متدرجة)", level=1)

    layers_rows = [
        [
            "الطبقة 1: حماية الخصوصية وحظر الأسرار (Zero-Secret Guard)",
            "لا يوجد أي حقل لإدخال كلمات مرور الحسابات الحقيقية أو أكواد 2FA الاحتياطية؛ وفوق ذلك تفحص دالة التشفير القاموس برمجياً وترفض حفظ أي ملف يحتوي على مفاتيح بأسماء سرية، مع مسح الحافظة تلقائياً بعد نسخ كلمة مرور مولّدة.",
        ],
        [
            "الطبقة 2: التشفير الموثّق والهجين ما بعد الكم (AEAD + NIST FIPS 203)",
            "استخدام التشفير الهجين ML-KEM-768 + AES-256-GCM مع اشتقاق مفاتيح PBKDF2-HMAC-SHA256 بعدد 600,000 دورة وملح عشوائي 128-bit وبيانات إضافية موثقة (AAD)؛ مما يحقق السرية ضد الحواسيب الكمية ويكشف التلاعب ببت واحد.",
        ],
        [
            "الطبقة 3: الربط الرياضي بالنطاق ضد التصيّد (Origin-Bound FIDO2)",
            "اعتماد مفاتيح المرور (Passkeys / WebAuthn) كطبقة دفاع عليا تربط التوقيع الرقمي بنطاق الموقع الأصلي (RP ID) فتمنع اعتراض الجلسات عبر وكلاء التصيّد الوسيط العكسي.",
        ],
        [
            "الطبقة 4: السيادة المحلية الكاملة وجدار منع الهلوسة الرقمية",
            "يعمل الخادم محلياً على 127.0.0.1 فقط بدون أي طلبات خارجية (مقاوم لـ SSRF وتسريب البيانات)، وأي صياغة نصية من نموذج محلي تخضع لجدار فحص يتحقق من تطابق كل عدد مذكور مع مخرجات المُحسّن الحتمية.",
        ],
        [
            "الطبقة 5: التحقق التفاضلي المستقل في خيط خلفي (Warshall Oracle)",
            "مُتحقق مرجعي مكتوب بمصفوفات بوليانية وخوارزمية Floyd-Warshall بدون أي كود مشترك مع النواة الأساسية، يعمل في خيط خلفي بشريط تقدم حي دون تجميد الواجهة للتحقق من تطابق الحلول.",
        ],
        [
            "الطبقة 6: نواة البرهان الرياضي الرسمي المترجمة (Lean 4.36.0)",
            "إثبات آلي رسمي لاثنتي عشرة نظرية رياضية خالية تماماً من الفجوات (0 sorry) حول رتابة الإغلاق المتعدي وسلامة التقليم والقطع الأدنى ومقاومة كلمات المرور وتجزئة شامير، مع التحقق التنفيذي وختم كل خطة ببصمة LEAN4-PROOF-SHA256.",
        ],
    ]
    add_styled_rtl_table(
        doc,
        headers=["طبقة الحماية / التأكيد", "آلية التنفيذ الهندسي والأثر الأمني"],
        rows=layers_rows,
    )

    # ==================== 6. الإثباتات الرياضية والتجريبية والأرقام المقاسة ====================
    add_rtl_heading(doc, "خامساً: الإثباتات الرياضية والتشفرية والتجريبية والأرقام الفعلية المقاسة", level=1)

    add_rtl_heading(doc, "1. الصياغة الرياضية الدقيقة لدالة الهدف الموحدة (تطابق 100% بين العرض والتحسين)", level=2)
    add_rtl_p(
        doc,
        "لضمان الصدق الرياضي الكامل أمام لجان التحكيم، يحسّن المحرك نفس المقياس الذي تعرضه الواجهة بالضبط عبر التصغير المعجمي للثلاثية: "
        "Objective(A) = ( |Reach(E_A)| , max_{v in V} |Reach({v})| , Minutes(A) ). "
        "حيث يمثل المركب الأول إجمالي الحسابات المعرّضة للسقوط من نقاط الدخول المكشوفة بدون أي تكرار في العدّ، "
        "ويكسر المركب الثاني التعادل بتقليل أقصى انفجار منفرد عبر كافة عقد الشبكة V (دفاع بعمق حتى لو سقط حساب مستقبلاً)، "
        "ويكسر المركب الثالث التعادل بأقل إجمالي دقائق مستهلكة لمنع إضافة أي إجراء عديم الأثر.",
    )

    add_rtl_heading(doc, "2. النظريات الاثنتا عشرة المبرهنة رسمياً بمترجم Lean 4.36.0 (0 sorry)", level=2)
    add_rtl_p(
        doc,
        "في الملف المصدري lean_kernel/GraphProofs.lean، تم إثبات 12 نظرية رياضية آلياً والتحقق منها بمترجم Lean 4.36.0 دون أي فرضية غير مبرهنة (sorry_count = 0) لربط أمان الشبكة وصعوبة كلمات المرور وتجزئة شامير معاً:",
    )
    lean_rows = [
        ["reach_mono", "رتابة الإغلاق المتعدي: حذف أي مجموعة من حواف الاسترداد لا ينشئ أي مسار وصول جديد على الإطلاق."],
        ["atRisk_mono", "سلامة التقليم في Branch-and-Bound: تطبيق كافة الإجراءات المتبقية الممكنة معاً يعطي حداً سفلياً صحيحاً 100% لا يستبعد أي حل أمثل."],
        ["reach_preserves_cut_side", "انغلاق الوصول داخل طرف المصدر متى قُطعت كافة الحواف العابرة للقطع."],
        ["valid_cut_isolates_target", "سلامة عزل Edmonds-Karp Min-Cut: أي قطع يفصل المداخل المكشوفة عن الحساب المستهدف يجعل قابلية اختراقه تساوي صفراً يقيناً."],
        ["parallel_knapsack_fails", "برهان رسمي بمثال مضاد محوسب يثبت أن فائدة قطع مسارين متوازيين معاً (1) أكبر من مجموع فائدة كل منهما منفرداً (0 + 0)."],
        ["passkey_blocks_aitm_iff", "توصيف منطقي يثبت أن Passkey هو المستوى الوحيد غير المعرّض للدخول المباشر تحت نموذج التصيّد الوسيط AiTM."],
        ["password_search_space_mono", "رتابة مساحة البحث في كلمات المرور: زيادة الطول وتوسيع الأبجدية يضمنان نمو فضاء التخمين A^L بدون تراجع."],
        ["dp_token_cost_le_uniform", "برهان سقوط التكلفة الفعلية عند اكتشاف الأنماط الشائعة بالبرمجة الديناميكية مقارنة بالتوليد المنتظم."],
        ["augmented_transform_beats_87bits", "برهان محوسب يثبت أن حقن 14 خانة CSPRNG من سلة الـ 77 رمزاً يضمن 77^14 > 2^87."],
        ["upgrade_guarantees_strong_bound", "مبرهنة تحقق ترقية كلمة المرور: تضمن تخطي حد 80 bit والتحسن الصارم فوق القوة الضعيفة السابقة."],
        ["shamir_quorum_sufficient", "برهان كفاية النصاب الرياضي لتجزئة شامير (2 <= k <= n <= collected) لاستعادة السر بدون نقطة فشل مفردة."],
        ["shamir_shortfall_blocks_recovery", "برهان رفض وحجب الاستعادة قطعياً عند جمع أقل من k حصص من تجزئة شامير."],
    ]
    add_styled_rtl_table(
        doc,
        headers=["اسم النظرية في Lean 4", "المضمون الرياضي والأمني المُثبَت رسمياً"],
        rows=lean_rows,
    )

    add_rtl_heading(doc, "3. البرهان التجريبي المقاس على 5,000 شبكة حسابات عشوائية (Warshall vs. B&B vs. Knapsack)", level=2)
    add_callout_box(
        doc,
        "نتيجة القياس الفعلي الموثّق في reports/benchmark_results.json:",
        "• إجمالي شبكات الحسابات العشوائية المفحوصة ضد الحصر الشامل المرجعي المستقل (Warshall): 5,000 حالة.\n"
        "• تطابق مُحسّن المشروع (Branch-and-Bound) مع الحل الأمثل المرجعي: 5,000 من 5,000 حالة (نسبة تطابق 100.00%، صفر اختلافات!).\n"
        "• نسبة فشل خوارزمية 0-1 Knapsack الجمعية التقليدية على نفس الـ 5,000 حالة: فشلت في 3,662 حالة (73.24% خطط دون المستوى الأمثل)، منها 1,493 حالة (29.86%) تركت حسابات معرّضة للاختراق أكثر مما تتركه خطة المشروع بنفس الوقت المتاح!",
        bg_hex=SOFT_BLUE_HEX,
        border_hex=EMERALD_HEX,
    )

    add_rtl_heading(doc, "4. القياس الزمني الفعلي على سيناريو الطالب الجامعي الواقعي (10 حسابات — 30 إجراءً مرشحاً)", level=2)
    perf_rows = [
        ["5 دقائق", "من 10 إلى 5 حسابات", "9", "3 دقائق", "نعم (True)", "22", "1.21 ms"],
        ["10 دقائق", "من 10 إلى 3 حسابات", "7", "10 دقائق", "نعم (True)", "160", "4.74 ms"],
        ["15 دقيقة", "من 10 إلى حساب واحد", "9", "15 دقيقة", "نعم (True)", "561", "14.89 ms"],
        ["20 دقيقة", "من 10 إلى 0 حسابات", "9", "19 دقيقة", "نعم (True)", "1,865", "49.37 ms"],
        ["25 دقيقة", "من 10 إلى 0 حسابات", "5", "25 دقيقة", "نعم (True)", "1,502", "57.75 ms"],
        ["30 دقيقة", "من 10 إلى 0 حسابات", "5", "25 دقيقة", "نعم (True)", "8,110", "260.87 ms"],
        ["40 دقيقة", "من 10 إلى 0 حسابات", "3", "37 دقيقة", "انتهت المهلة بصدق (False)", "51,456", "1502.87 ms"],
    ]
    add_styled_rtl_table(
        doc,
        headers=[
            "ميزانية الوقت",
            "الحسابات المعرّضة",
            "أقصى انفجار",
            "الوقت المستهلك",
            "مضمون الأمثلية",
            "عقد البحث",
            "الزمن الفعلي",
        ],
        rows=perf_rows,
        bold_first_col=True,
    )

    add_rtl_heading(doc, "5. الإثباتات التشفيرية وحزمة الاختبارات البرمجية الآلية (30 اختباراً ناجحاً)", level=2)
    add_rtl_p(
        doc,
        "• إثبات سلامة التشفير وكشف التلاعب: يستخدم المشروع معيار التشفير الهجين NIST FIPS 203 ML-KEM-768 + AES-256-GCM مع PBKDF2-HMAC-SHA256 بعدد 600,000 دورة وملح 128-bit، وتجزئة شامير GF(256) مع بطاقات QR ونافذة معاينة وطباعة داخلية بدون حظر نوافذ منبثقة.\n"
        "• إثبات دقة فحص كلمات المرور وكشف التصيّد: يفصل الفاحص علمياً بين L * log2(|Sigma|) وlog2(Guesses) مع فحص HIBP k-Anonymity الحقيقي وأوزان انحدار لوجستي مُدرّبة على 2,400 عينة بدقة اختبار 99.6% لكلمات المرور و100.0% (Precision 100%, F1 100%) لروابط التصيّد + MiniLM/BERT ONNX.\n"
        "• حزمة الاختبارات الآلية والتوافق البتي بين Python والمتصفح (Parity Tests): المشروع مغطى بالكامل بـ 30 اختباراً آلياً شاملاً عبر pytest تجتاز كلها بنسبة 100%.",
    )

    # ==================== 7. مطابقة معايير التقييم والشفافية العلمية ودليل التشغيل ====================
    add_rtl_heading(doc, "سادساً: مطابقة المعايير الخمسة الرسمية للمسابقة والشفافية العلمية", level=1)

    rubric_rows = [
        [
            "1. وضوح فكرة الأداة ومدى فائدتها للمستخدم",
            "فكرة محورية واحدة واضحة منذ اللحظة الأولى تخاطب غير المتخصصين بلغة يومية مباشرة («لو حساب X اتخطف يقع معاه Y حسابات»)، وتحمي حسابات الطالب والمواطن الفعلية بوقته المتاح دون لمس أسراره.",
        ],
        [
            "2. صحة الخوارزمية المستخدمة (Logic) ودقة النتائج",
            "خوارزميات قياسية محكمة (BFS، Tarjan SCC، Exact Branch-and-Bound، Edmonds-Karp Min-Cut، DP Tokenization، AES-256-GCM) موثّقة ببراهين Lean 4 ومطابقة 100% على 5,000 حالة اختبار.",
        ],
        [
            "3. سهولة الاستخدام والتعامل مع الأداة",
            "توليد تلقائي للجراف بدون رسم يدوي، سيناريوهات جاهزة بضغطة زر، محاكاة بصرية لسقوط الدومينو، وتصدير بطاقات وتقارير جاهزة للطباعة.",
        ],
        [
            "4. جودة الكود البرمجي وتنظيمه (Clean Code)",
            "فصل معماري نقي بين النواة الرياضية (src/core/) وطبقة العرض (src/ui/) ونواة البراهين (lean_kernel/) وحزمة الاختبارات (tests/) مع توثيق كامل ومستودع Git قياسي نظيف.",
        ],
        [
            "5. استخدام أساليب حديثة ودقة الأداء وجودة الواجهة",
            "واجهة عصرية فاتحة ومتجاوبة مع الهواتف والحواسيب، تدعم معيار 2026 اللاباسووردي (Passkeys / FIDO2 WebAuthn)، تجزئة شامير GF(256)، محرك ذكاء اصطناعي هجين (Markov-PCFG + Opt-In MiniLM/BERT ONNX)، واستضافة ويب حية عبر GitHub Pages بجانب تقارير OASIS SARIF 2.1.0.",
        ],
    ]
    add_styled_rtl_table(
        doc,
        headers=["معيار التقييم الرسمي في إعلان جامعة بورسعيد", "تحقيق المعيار وإثباته داخل المشروع"],
        rows=rubric_rows,
    )

    add_callout_box(
        doc,
        "الشفافية والأمانة العلمية في حدود النموذج:",
        "1. تقيس الأداة مخاطر بنية استرداد الحسابات وإعدادات الحماية المعلنة محلياً، ولا تتصل بحسابات المستخدم الفعلية على الإنترنت.\n"
        "2. تفعيل SIM PIN وقفل إشعارات الشاشة يحمي من سرقة الهاتف الفعلية أو نقل الشريحة لجهاز آخر، ولا يمنع هجوم استبدال الشريحة (SIM Swap) عبر شركة الاتصالات (ولهذا يوصي البرنامج بنقل الحسابات الحساسة إلى تطبيق مصادقة أو Passkey).\n"
        "3. الأزمنة المحددة للإجراءات (3 إلى 5 دقائق) هي أزمنة تقديرية لمتوسط المستخدم العادي.",
        bg_hex=LIGHT_BG_HEX,
        border_hex=NAVY_HEX,
    )

    add_rtl_heading(doc, "سابعاً: طرق تشغيل وتجربة المشروع للمحكّمين والمستخدمين", level=1)
    add_bullet(
        doc,
        "الطريقة الأولى — التشغيل الفوري عبر الإنترنت (GitHub Pages بدون تثبيت):",
        "بفتح رابط الاستضافة الحية للمستودع من أي متصفح حاسوب أو هاتف محمول، تعمل الأداة بكامل ميزاتها وتشفيرها محلياً داخل المتصفح.",
    )
    add_bullet(
        doc,
        "الطريقة الثانية — التشغيل بضغطة زر على نظام Windows:",
        "بتشغيل ملف run.bat (أو ملف dist\\WeakestLink\\WeakestLink.exe من النسخة المحمولة WeakestLink-Windows-Portable.zip دون الحاجة لتثبيت Python).",
    )
    add_bullet(
        doc,
        "الطريقة الثالثة — تشغيل الاختبارات الآلية للمراجعة البرمجية:",
        "تنفيذ الأمر pytest tests/ -v للتأكد من نجاح كافة الاختبارات الـ 30 ومطابقة الخوارزميات أمام اللجنة.",
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(output_path))
    print(f"Saved Word document successfully: {output_path}")


def _configure_utf8_stdio() -> None:
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


if __name__ == "__main__":
    _configure_utf8_stdio()
    proj_root = Path(__file__).resolve().parent.parent
    screenshots_dir = proj_root / "assets" / "screenshots"
    img1 = screenshots_dir / "dashboard_2026_lean4.png"
    img2 = screenshots_dir / "ai_bert_lean4_2026.png"

    out_inside_repo = proj_root / "توثيق_مشروع_الحلقة_الأضعف_جامعة_بورسعيد.docx"
    out_workspace_root = proj_root.parent / "توثيق_مشروع_الحلقة_الأضعف_جامعة_بورسعيد.docx"
    out_web_static = proj_root / "src" / "ui" / "static" / "Weakest_Link_Project_Guide_PSU.docx"

    build_document(out_inside_repo, img1, img2)
    build_document(out_workspace_root, img1, img2)
    build_document(out_web_static, img1, img2)

use calamine::{Data, Reader, Xlsx, open_workbook_from_rs};
use domain::{AppError, OcrMode, OcrProvider, Result};
use quick_xml::{Reader as XmlReader, events::Event};
use std::io::{Cursor, Read};
use std::path::Path;
use zip::ZipArchive;

#[derive(Debug, Clone)]
pub struct ExtractedDocument {
    pub text: String,
    pub page_count: Option<i32>,
    pub extraction_method: String,
}

const TEXT_EXTS: &[&str] = &[
    "txt", "md", "csv", "tsv", "json", "html", "htm", "xml", "sql", "py", "java", "js", "ts",
];
const IMAGE_EXTS: &[&str] = &["jpg", "jpeg", "png", "webp"];

pub async fn extract_document_text(
    filename: &str,
    bytes: &[u8],
    ocr_mode: OcrMode,
    ocr: Option<&dyn OcrProvider>,
) -> Result<ExtractedDocument> {
    let ext = Path::new(filename)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_lowercase)
        .unwrap_or_default();

    if TEXT_EXTS.contains(&ext.as_str()) {
        let text = String::from_utf8_lossy(bytes).into_owned();
        return Ok(ExtractedDocument {
            text,
            page_count: None,
            extraction_method: format!("plain_{ext}"),
        });
    }

    if IMAGE_EXTS.contains(&ext.as_str()) {
        if matches!(ocr_mode, OcrMode::Never) {
            return Err(AppError::Validation(
                "Image extraction requires OCR, but ocr_mode is 'never'.".to_owned(),
            ));
        }
        let Some(provider) = ocr else {
            return Err(AppError::Config(
                "Image OCR requested, but no Gemini/OpenAI API key is configured.".to_owned(),
            ));
        };
        let mime = match ext.as_str() {
            "png" => "image/png",
            "webp" => "image/webp",
            _ => "image/jpeg",
        };
        let text = provider.extract_text_from_image(bytes, mime).await?;
        return Ok(ExtractedDocument {
            text,
            page_count: Some(1),
            extraction_method: "vision_ocr".to_owned(),
        });
    }

    match ext.as_str() {
        "pdf" => extract_pdf(bytes, ocr_mode, ocr).await,
        "docx" => extract_docx(bytes),
        "pptx" => extract_pptx(bytes),
        "xlsx" | "xlsm" => extract_xlsx(bytes),
        other => Err(AppError::Validation(format!(
            "Unsupported document format '.{other}'."
        ))),
    }
}

async fn extract_pdf(
    bytes: &[u8],
    ocr_mode: OcrMode,
    ocr: Option<&dyn OcrProvider>,
) -> Result<ExtractedDocument> {
    let page_count = lopdf::Document::load_mem(bytes)
        .ok()
        .map(|d| d.get_pages().len() as i32);

    let extracted = pdf_extract::extract_text_from_mem(bytes).unwrap_or_default();
    let trimmed = extracted.trim();
    if trimmed.len() >= 40 && !matches!(ocr_mode, OcrMode::Always) {
        return Ok(ExtractedDocument {
            text: trimmed.to_owned(),
            page_count,
            extraction_method: "pdf_text".to_owned(),
        });
    }

    if !matches!(ocr_mode, OcrMode::Never) {
        if let Some(provider) = ocr {
            if let Ok(ocr_text) = provider
                .extract_text_from_image(bytes, "application/pdf")
                .await
            {
                if !ocr_text.trim().is_empty() {
                    return Ok(ExtractedDocument {
                        text: ocr_text,
                        page_count,
                        extraction_method: "pdf_vision_ocr".to_owned(),
                    });
                }
            }
        }
    }

    Ok(ExtractedDocument {
        text: trimmed.to_owned(),
        page_count,
        extraction_method: "pdf_text".to_owned(),
    })
}

fn extract_docx(bytes: &[u8]) -> Result<ExtractedDocument> {
    let mut archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| AppError::Validation(format!("Invalid DOCX archive: {e}")))?;

    let mut out = Vec::new();
    for idx in 0..archive.len() {
        let mut file = archive
            .by_index(idx)
            .map_err(|e| AppError::Validation(format!("DOCX entry error: {e}")))?;
        let Ok(raw_name) = file.name() else {
            continue;
        };
        let name = raw_name.into_owned();
        if name == "word/document.xml"
            || name.starts_with("word/header")
            || name.starts_with("word/footer")
        {
            let mut xml = String::new();
            let _ = file.read_to_string(&mut xml);
            let text = collect_xml_text(&xml, "w:t", "w:p");
            if !text.is_empty() {
                out.push(text);
            }
        }
    }

    Ok(ExtractedDocument {
        text: out.join("\n\n"),
        page_count: None,
        extraction_method: "docx_xml".to_owned(),
    })
}

fn extract_pptx(bytes: &[u8]) -> Result<ExtractedDocument> {
    let mut archive = ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| AppError::Validation(format!("Invalid PPTX archive: {e}")))?;

    let mut slide_names = Vec::new();
    for idx in 0..archive.len() {
        if let Ok(file) = archive.by_index(idx) {
            if let Ok(raw_name) = file.name() {
                let name = raw_name.into_owned();
                if (name.starts_with("ppt/slides/slide")
                    || name.starts_with("ppt/notesSlides/notesSlide"))
                    && name.ends_with(".xml")
                {
                    slide_names.push(name);
                }
            }
        }
    }
    slide_names.sort();

    let mut sections = Vec::new();
    for name in &slide_names {
        if let Ok(mut file) = archive.by_name(name) {
            let mut xml = String::new();
            let _ = file.read_to_string(&mut xml);
            let text = collect_xml_text(&xml, "a:t", "a:p");
            if !text.is_empty() {
                sections.push(format!("[{name}]\n{text}"));
            }
        }
    }

    Ok(ExtractedDocument {
        text: sections.join("\n\n"),
        page_count: Some(slide_names.len() as i32),
        extraction_method: "pptx_xml".to_owned(),
    })
}

fn extract_xlsx(bytes: &[u8]) -> Result<ExtractedDocument> {
    let mut workbook: Xlsx<_> = open_workbook_from_rs(Cursor::new(bytes))
        .map_err(|e| AppError::Validation(format!("Invalid XLSX workbook: {e}")))?;

    let sheet_names = workbook.sheet_names().to_vec();
    let mut out = Vec::new();
    for sheet in &sheet_names {
        if let Ok(range) = workbook.worksheet_range(sheet) {
            let mut rows_text = Vec::new();
            for row in range.rows() {
                let cells: Vec<String> = row
                    .iter()
                    .map(|c| match c {
                        Data::Empty => String::new(),
                        other => other.to_string(),
                    })
                    .collect();
                if cells.iter().any(|s| !s.is_empty()) {
                    rows_text.push(cells.join("\t"));
                }
            }
            if !rows_text.is_empty() {
                out.push(format!("[Sheet: {sheet}]\n{}", rows_text.join("\n")));
            }
        }
    }

    Ok(ExtractedDocument {
        text: out.join("\n\n"),
        page_count: Some(sheet_names.len() as i32),
        extraction_method: "xlsx_calamine".to_owned(),
    })
}

fn collect_xml_text(xml: &str, text_tag: &str, para_tag: &str) -> String {
    let mut reader = XmlReader::from_str(xml);
    reader.config_mut().trim_text(false);
    let mut in_text = false;
    let mut buf = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) if e.name().as_ref() == text_tag => in_text = true,
            Ok(Event::End(e)) if e.name().as_ref() == text_tag => in_text = false,
            Ok(Event::End(e)) if e.name().as_ref() == para_tag => {
                if !buf.ends_with('\n') {
                    buf.push('\n');
                }
            }
            Ok(Event::Text(t)) if in_text => {
                buf.push_str(&t.xml_content(quick_xml::XmlVersion::default()));
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }

    buf.trim().to_owned()
}

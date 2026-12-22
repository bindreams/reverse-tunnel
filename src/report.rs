/// `err` and its causes as anyhow's `{:#}` writes them, except:
/// - a `goetia::Error` is written by its `report()`: goetia's `Display` is only the outermost context, and only
///   `report` includes a failed tool's stderr and remedies;
/// - a cause that the error above it already gives is not repeated: tungstenite's and cosca's errors include theirs.
pub fn report(err: &anyhow::Error) -> String {
    let mut messages = Vec::new();
    let mut above: Option<String> = None;
    for link in err.chain() {
        if let Some(goetia) = link.downcast_ref::<goetia::Error>() {
            messages.push(goetia.report().to_string());
            break;
        }
        let text = link.to_string();
        if !above.is_some_and(|above| gives(&above, &text)) {
            messages.push(text.clone());
        }
        above = Some(text);
    }
    messages.join(": ")
}

/// Whether the message `error` includes `cause`: `<context>: <cause>`, `<cause>; <note>`, or nothing else.
fn gives(error: &str, cause: &str) -> bool {
    let context = error.strip_suffix(cause);
    let note = error.strip_prefix(cause);
    context.is_some_and(|context| context.is_empty() || context.ends_with(": "))
        || note.is_some_and(|note| note.starts_with("; "))
}

#[cfg(test)]
#[path = "report_tests.rs"]
mod tests;

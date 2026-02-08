// Editor + hidden textarea approach
const editor = document.getElementById('editor');         // visible editable div
const hiddenTextarea = document.getElementById('email_text'); // hidden textarea (server value + will be submitted)
const form = document.getElementById('analyzeForm');

const keywords = [
  "password","verify","click","bank","account","login",
  "urgent","suspend","confirm","update","credentials",
  "security","wire","transfer","payment","ssn","pin","reset","validate"
];

// escape HTML (to prevent accidental HTML injection into editor)
function escapeHtml(str){
  return str.replace(/[&<>"']/g, (m)=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
}

// convert plain text to highlighted HTML (wrap matched keywords in <span class="kw">)
function highlightText(plain){
  // escape first, then replace keywords
  let s = escapeHtml(plain);
  keywords.forEach(k=>{
    const re = new RegExp('\\b(' + k.replace(/[-/\\^$*+?.()|[\]{}]/g, '\\$&') + ')\\b','gi');
    s = s.replace(re, '<span class="kw">$1</span>');
  });
  // preserve newlines as <br>
  s = s.replace(/\n/g, '<br>');
  return s;
}

// Initialize editor from server-rendered hidden textarea (preserves content after Analyze)
function initEditorFromHidden(){
  const serverText = hiddenTextarea.value || '';
  // place plain text into editor (we'll set innerHTML to highlighted version)
  editor.innerHTML = highlightText(serverText);
  // put caret at end (optional)
  placeCaretAtEnd(editor);
}

// On input: compute plain text and update highlighted HTML
function onEditorInput(){
  // get plain text (preserves newlines)
  const plain = editor.innerText || editor.textContent || '';
  // update innerHTML with highlights
  const newHtml = highlightText(plain);
  // set only if different to minimize caret loss
  if (editor.innerHTML !== newHtml) {
    editor.innerHTML = newHtml;
    // try to restore caret at end
    placeCaretAtEnd(editor);
  }
}

// copy editor plain text into hidden textarea before submit
function onFormSubmit(e){
  const plain = editor.innerText || editor.textContent || '';
  hiddenTextarea.value = plain;
  // allow form to submit normally
}

// helper: move caret to end of contenteditable
function placeCaretAtEnd(el) {
  el.focus();
  if (typeof window.getSelection !== "undefined" && typeof document.createRange !== "undefined") {
    const range = document.createRange();
    range.selectNodeContents(el);
    range.collapse(false);
    const sel = window.getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
  }
}

// attach listeners
if (editor && hiddenTextarea && form) {
  initEditorFromHidden();

  // input events: we use 'input' and 'keyup' for better responsiveness
  editor.addEventListener('input', onEditorInput);
  editor.addEventListener('keyup', onEditorInput);

  // keep scroll synced if editor becomes scrollable (editor is single element)
  editor.addEventListener('scroll', () => {
    // no overlay to sync now
  });

  // before submit copy text to hidden textarea
  form.addEventListener('submit', onFormSubmit);
}

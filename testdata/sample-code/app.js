function renderProfile(el, htmlInput, expr) {
  el.innerHTML = htmlInput;
  return eval(expr);
}

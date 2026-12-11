(function () {
  // Category -> topic hint + gentle wellbeing note
  var cat = document.getElementById("category");
  var topic = document.getElementById("topic");
  var note = document.getElementById("wellbeing-note");
  function sync() {
    if (!cat) return;
    var opt = cat.options[cat.selectedIndex];
    if (topic && opt && opt.dataset.hint) topic.placeholder = opt.dataset.hint;
    if (note) note.hidden = cat.value !== "wellbeing";
  }
  if (cat) { cat.addEventListener("change", sync); sync(); }

  // Move focus to the error summary so screen-reader and keyboard users notice it
  var summary = document.getElementById("error-summary");
  if (summary) { summary.focus(); summary.scrollIntoView({ block: "center" }); }

  // Copy reference number
  var copy = document.getElementById("copy-ref");
  if (copy) {
    copy.addEventListener("click", function () {
      var text = copy.dataset.copy;
      var done = function () { copy.lastChild.textContent = " Copied!"; };
      if (navigator.clipboard) { navigator.clipboard.writeText(text).then(done, function () {}); }
    });
  }
})();

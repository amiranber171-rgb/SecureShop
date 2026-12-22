/* SecureShop progressive UI enhancements (external file, no eval, no inline handlers) */

(function () {
  "use strict";

  function initPasswordToggles() {
    var buttons = document.querySelectorAll("[data-toggle-password]");
    buttons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var targetId = btn.getAttribute("data-toggle-password");
        var input = document.getElementById(targetId);
        if (!input) {
          return;
        }
        var isHidden = input.type === "password";
        input.type = isHidden ? "text" : "password";
        btn.setAttribute("aria-pressed", isHidden ? "true" : "false");
        btn.textContent = isHidden ? "Hide" : "Show";
      });
    });
  }

  function initQuantitySteppers() {
    var steppers = document.querySelectorAll("[data-qty-stepper]");
    steppers.forEach(function (wrapper) {
      var input = wrapper.querySelector("input[type='number']");
      if (!input) {
        return;
      }
      wrapper.querySelectorAll("[data-step]").forEach(function (btn) {
        btn.addEventListener("click", function () {
          var delta = parseInt(btn.getAttribute("data-step"), 10);
          var minVal = parseInt(input.min || "1", 10);
          var maxVal = parseInt(input.max || "99", 10);
          var current = parseInt(input.value || String(minVal), 10);
          if (isNaN(current)) {
            current = minVal;
          }
          var nextVal = Math.max(minVal, Math.min(maxVal, current + delta));
          input.value = String(nextVal);
        });
      });
    });
  }

  function initPasswordChecklists() {
    var lists = document.querySelectorAll("[data-password-checklist]");
    lists.forEach(function (list) {
      var pwId = list.getAttribute("data-password-checklist");
      var confirmId = list.getAttribute("data-password-confirm");
      var pwInput = document.getElementById(pwId);
      var confirmInput = confirmId ? document.getElementById(confirmId) : null;
      if (!pwInput) {
        return;
      }

      function refresh() {
        var val = pwInput.value || "";
        var checks = {
          length: val.length >= 10 && val.length <= 128,
          upper: /[A-Z]/.test(val),
          lower: /[a-z]/.test(val),
          digit: /[0-9]/.test(val),
          match: confirmInput ? (val.length > 0 && val === confirmInput.value) : true
        };
        list.querySelectorAll("[data-rule]").forEach(function (item) {
          var key = item.getAttribute("data-rule");
          var met = Boolean(checks[key]);
          item.classList.toggle("is-met", met);
          var marker = item.querySelector(".ss-rule-mark");
          if (marker) {
            marker.textContent = met ? "[OK]" : "[ ]";
          }
        });
      }

      pwInput.addEventListener("input", refresh);
      if (confirmInput) {
        confirmInput.addEventListener("input", refresh);
      }
      refresh();
    });
  }

  function initAutoDismissFlashes() {
    var alerts = document.querySelectorAll(".alert[data-autodismiss='true']");
    alerts.forEach(function (el) {
      window.setTimeout(function () {
        if (window.bootstrap && window.bootstrap.Alert) {
          var inst = window.bootstrap.Alert.getOrCreateInstance(el);
          inst.close();
        } else {
          el.remove();
        }
      }, 5500);
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    initPasswordToggles();
    initQuantitySteppers();
    initPasswordChecklists();
    initAutoDismissFlashes();
  });
})();

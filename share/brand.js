fetch("/localdesk/branding.json").then(function (response) {
  return response.json();
}).then(function (view) {
  const name = view.assistant_name || view.organization_name || "LocalDesk";
  const page = document.body.getAttribute("data-page") || "LocalDesk";
  document.title = name + " · " + page;
  document.querySelectorAll("[data-brand-name]").forEach(function (node) {
    node.textContent = view.organization_name || name;
  });
  document.querySelectorAll("[data-brand-message]").forEach(function (node) {
    node.textContent = view.sign_in_message || "";
  });
  document.querySelectorAll("[data-brand-welcome]").forEach(function (node) {
    node.textContent = view.welcome || "";
  });
  document.querySelectorAll("[data-brand-footer]").forEach(function (node) {
    const support = view.support_contact ? "Support: " + view.support_contact : "";
    node.textContent = [view.footer || "", support].filter(Boolean).join(" ");
  });
  const dark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  const assets = view.assets || {};
  const logo = dark && assets.logo_dark ? assets.logo_dark : assets.logo_light;
  document.querySelectorAll("[data-brand-logo]").forEach(function (img) {
    if (!logo) {
      img.hidden = true;
      return;
    }
    img.hidden = false;
    img.alt = view.organization_name || name;
    img.src = logo;
  });
}).catch(function () {});

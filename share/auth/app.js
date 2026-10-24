document.getElementById("signin").addEventListener("submit", function (event) {
  event.preventDefault();
  var status = document.getElementById("status");
  status.textContent = "";
  var payload = {
    email: document.getElementById("email").value.trim(),
    password: document.getElementById("password").value,
    totp: document.getElementById("totp").value.trim()
  };
  fetch("/api/v1/auths/signin", {
    method: "POST",
    headers: { "Content-Type": "application/json", "Accept": "application/json" },
    body: JSON.stringify(payload)
  }).then(function (response) {
    return response.json().then(function (body) {
      return { ok: response.ok, body: body };
    });
  }).then(function (result) {
    var token = result.body && result.body.token;
    if (!result.ok || !token) {
      status.textContent = (result.body && result.body.detail) || "Sign-in did not finish.";
      return;
    }
    document.cookie = "token=" + token + "; Path=/; SameSite=Lax";
    try {
      localStorage.setItem("token", token);
    } catch (err) {
      status.textContent = "";
    }
    location.assign("/");
  }).catch(function () {
    status.textContent = "Sign-in did not finish.";
  });
});

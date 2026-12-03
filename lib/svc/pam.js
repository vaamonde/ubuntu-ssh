'use strict';
// /etc/pam.d/sshd — liga/desliga o Google Authenticator (TOTP) e a senha do Linux (common-auth).

const RE_TOTP = /^\s*auth\s+(?:required|requisite|sufficient)\s+pam_google_authenticator\.so\b(.*)$/;
const RE_TOTP_C = /^\s*#\s*auth\s+(?:required|requisite|sufficient)\s+pam_google_authenticator\.so\b/;
const RE_COMMON = /^\s*@include\s+common-auth\s*$/;
const RE_COMMON_C = /^\s*#\s*@include\s+common-auth\s*$/;

function state(text) {
  const lines = text.split('\n');
  const t = lines.map((l) => RE_TOTP.exec(l)).find(Boolean);
  return {
    totp: !!t, nullok: !!t && /\bnullok\b/.test(t[1]),
    commonAuth: lines.some((l) => RE_COMMON.test(l)),
    commonAuthCommented: lines.some((l) => RE_COMMON_C.test(l))
  };
}

/** opts: { totp:boolean, nullok:boolean, password:boolean } (undefined = não mexe) */
function apply(text, opts) {
  let lines = text.split('\n');
  if (opts.password !== undefined) {
    const i = lines.findIndex((l) => RE_COMMON.test(l)), c = lines.findIndex((l) => RE_COMMON_C.test(l));
    if (opts.password && i < 0 && c >= 0) lines[c] = lines[c].replace(/^\s*#\s*/, '');
    else if (opts.password && i < 0 && c < 0) lines.splice(Math.max(0, lines.findIndex((l) => /^\s*account\b/.test(l))), 0, '@include common-auth');
    else if (!opts.password && i >= 0) lines[i] = '#' + lines[i];
  }
  if (opts.totp !== undefined) {
    const line = 'auth required pam_google_authenticator.so' + (opts.nullok ? ' nullok' : '');
    const i = lines.findIndex((l) => RE_TOTP.test(l));
    if (opts.totp) {
      if (i >= 0) lines[i] = line;
      else {
        const c = lines.findIndex((l) => RE_TOTP_C.test(l));
        if (c >= 0) lines[c] = line;
        else {
          let at = lines.findIndex((l) => RE_COMMON.test(l) || RE_COMMON_C.test(l));
          if (at < 0) at = lines.findIndex((l) => /^\s*account\b/.test(l)) - 1;
          lines.splice(at + 1, 0, line);
        }
      }
    } else if (i >= 0) lines[i] = '#' + lines[i];
  }
  return lines.join('\n');
}

module.exports = { state, apply };

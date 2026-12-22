/**
 * Why a sign-in failed, in words. The code is in the address, where anybody can put
 * anything, so what isn't known here never reaches the page.
 */
export function loginErrorText(code: string, idpName = "your identity provider"): string {
  const idp = idpName.charAt(0).toUpperCase() + idpName.slice(1);
  switch (code) {
    case "provider_unavailable":
      return `${idp} didn't answer. Try again in a few minutes.`;
    case "not_completed":
      return `${idp} ended the sign-in. If you didn't cancel it yourself, ask an administrator whether you may use bridgerr.`;
    case "expired":
      return "It took too long, or bridgerr restarted in between. Start again.";
    case "not_verified":
      return `bridgerr couldn't verify the answer from ${idpName}. Try again, and tell an administrator if it keeps happening.`;
    case "deactivated":
      return "You are deactivated in bridgerr. Ask an administrator to change that.";
    case "username_taken":
      return "Somebody else has your username here. An administrator has to sort that out.";
    case "username_invalid":
      return `Your username has characters that bridgerr doesn't accept. Ask an administrator to change it in ${idpName}.`;
    case "internal":
      return "bridgerr couldn't save the sign-in. Try again, and tell an administrator if it keeps happening.";
    default:
      return "Try again, and tell an administrator if it keeps happening.";
  }
}

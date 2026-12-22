/**
 * Why a sign-in failed, in words. The code is in the address, where anybody can put
 * anything, so what isn't known here never reaches the page.
 */
export function loginErrorText(code: string, idpName = "your identity provider"): string {
  const idp = idpName.charAt(0).toUpperCase() + idpName.slice(1);
  switch (code) {
    case "provider_unavailable":
      return `${idp} didn't respond. Try again shortly.`;
    case "not_completed":
      return `Sign-in cancelled by ${idpName}. Contact an admin if you should have access.`;
    case "expired":
      return "Sign-in timed out. Try again.";
    case "not_verified":
      return `Couldn't verify sign-in with ${idpName}. Try again or contact an admin.`;
    case "deactivated":
      return "Account deactivated. Contact an admin.";
    case "username_taken":
      return "Username already in use. Contact an admin.";
    case "username_invalid":
      return `Invalid username characters. Contact an admin to update it in ${idpName}.`;
    case "internal":
      return "Couldn't save sign-in. Try again or contact an admin.";
    default:
      return "Sign-in failed. Try again or contact an admin.";
  }
}

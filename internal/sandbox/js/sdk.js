// The virtual module "bridgerr". Its types are in internal/sdk/adapter.d.ts.
// The entry module imports it before the adapter, so the hand-over global is
// gone by the time adapter code runs.
const sdk = globalThis.__bridgerr_sdk;
delete globalThis.__bridgerr_sdk;

export const defineAdapter = sdk.defineAdapter;
export const path = sdk.path;
export const UserError = sdk.UserError;
export const AccountMissingError = sdk.AccountMissingError;
export const HttpError = sdk.HttpError;
export const SqlError = sdk.SqlError;

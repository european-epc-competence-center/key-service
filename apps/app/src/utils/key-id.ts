/** Controller / issuer DID is the verification-method id without the fragment. */
export function controllerFromId(id: string): string {
  return id.split("#")[0] ?? id;
}

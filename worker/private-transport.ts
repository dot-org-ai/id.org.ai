// A closed transport rehearsal exports the actual issuer handlers only.
// Do not bind IdentityDO, a Test approval service or any provider material.
export { default, AuthService } from './private-issuer'

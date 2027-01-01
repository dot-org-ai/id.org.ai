/**
 * How requests to the local servers are made, in the CLIs and the test process.
 * Nothing is retried; two causes of failure that are this machine's, not the
 * issuer's, are taken away.
 */
import { Socket } from 'node:net'

/**
 * `localhost` is 127.0.0.1, where the servers listen. Resolved, it is two
 * addresses, and then Node gives each only 250 ms to connect: a busy machine
 * takes longer, and the request fails with ETIMEDOUT. The URL, and so the Host
 * header and the issuer, still say localhost.
 */
export function connectToOneAddress() {
  const connect = Socket.prototype.connect
  Socket.prototype.connect = function (...args) {
    const options = Array.isArray(args[0]) ? args[0][0] : args[0]
    if (options?.host === 'localhost') options.host = '127.0.0.1'
    return connect.apply(this, args)
  }
}

/** `fetch` on a connection of its own. A kept one may be closing at the server's end when it is used again. */
export function freshConnections(fetch) {
  return (input, init) => {
    const request = new Request(input, init)
    request.headers.set('connection', 'close')
    return fetch(request)
  }
}

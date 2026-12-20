const SUPPORTED_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];

const INSTRUCTIONS = 'Native shell access. run_shell runs with the service user\'s full privileges; read_file and write_file are limited to the configured allowed roots.';

class RpcError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

const rpcError = (id, code, message) => ({ jsonrpc: '2.0', id: id ?? null, error: { code, message } });
const rpcResult = (id, result) => ({ jsonrpc: '2.0', id, result });

const isObject = (value) => value !== null && typeof value === 'object';
const isRequest = (message) => isObject(message) && message.jsonrpc === '2.0' && typeof message.method === 'string';
const isClientResponse = (message) => isObject(message) && ('result' in message || 'error' in message);

export function createMcp({ tools, serverInfo }) {
  const methods = {
    initialize: (params) => ({
      protocolVersion: SUPPORTED_VERSIONS.includes(params?.protocolVersion) ? params.protocolVersion : SUPPORTED_VERSIONS[0],
      capabilities: { tools: { listChanged: false } },
      serverInfo,
      instructions: INSTRUCTIONS,
    }),
    ping: () => ({}),
    'tools/list': () => ({ tools: tools.definitions }),
    'tools/call': async (params) => {
      if (typeof params?.name !== 'string') throw new RpcError(-32602, 'params.name is required');
      const result = await tools.call(params.name, params.arguments);
      if (!result) throw new RpcError(-32602, `Unknown tool: ${params.name}`);
      return result;
    },
  };

  async function handle(message) {
    if (isClientResponse(message)) return null;
    if (!isRequest(message)) return rpcError(message?.id, -32600, 'Invalid Request');
    if (message.id === undefined) return null;
    if (!Object.hasOwn(methods, message.method)) return rpcError(message.id, -32601, `Method not found: ${message.method}`);
    try {
      return rpcResult(message.id, await methods[message.method](message.params));
    } catch (error) {
      if (error instanceof RpcError) return rpcError(message.id, error.code, error.message);
      throw error;
    }
  }

  async function handleBody(parsed) {
    if (!Array.isArray(parsed)) return handle(parsed);
    if (parsed.length === 0) return rpcError(null, -32600, 'Invalid Request');
    const responses = (await Promise.all(parsed.map(handle))).filter(Boolean);
    return responses.length > 0 ? responses : null;
  }

  return { handleBody };
}

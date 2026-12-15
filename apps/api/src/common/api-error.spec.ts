import { ConflictException, type ArgumentsHost } from '@nestjs/common';
import { vi } from 'vitest';
import { ApiExceptionFilter, apiError } from './api-error.js';

function hostWith(reply: object): ArgumentsHost {
  return { switchToHttp: () => ({ getResponse: () => reply }) } as unknown as ArgumentsHost;
}

function fakeReply(sent: boolean, headersSent = false) {
  const reply = {
    sent,
    raw: { headersSent },
    status: vi.fn(() => reply),
    type: vi.fn(() => reply),
    send: vi.fn(() => reply),
  };
  return reply;
}

describe('ApiExceptionFilter', () => {
  const error = new ConflictException(apiError('connection.not_duplicate', 'The asset is not marked as a duplicate'));

  it('responde con statusCode, error, code y message', () => {
    const reply = fakeReply(false);
    new ApiExceptionFilter().catch(error, hostWith(reply));
    expect(reply.status).toHaveBeenCalledWith(409);
    expect(reply.send).toHaveBeenCalledWith({
      statusCode: 409,
      error: 'Conflict',
      code: 'connection.not_duplicate',
      message: 'The asset is not marked as a duplicate',
    });
  });

  it('no vuelve a enviar si la respuesta ya salió (stream o SSE a medias)', () => {
    for (const reply of [fakeReply(true), fakeReply(false, true)]) {
      new ApiExceptionFilter().catch(error, hostWith(reply));
      expect(reply.status).not.toHaveBeenCalled();
      expect(reply.send).not.toHaveBeenCalled();
    }
  });
});

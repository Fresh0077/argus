"""在 multipart 解析器写入文件之前限制单文件和请求流。"""

from collections.abc import AsyncIterator, Awaitable, Callable

from fastapi import Request, Response
from fastapi.routing import APIRoute
from python_multipart.exceptions import MultipartParseError
from starlette.formparsers import MultiPartException, MultiPartParser

from app.core.config import settings
from app.core.errors import ApiError
from app.core.security import enforce_origin
from app.schemas.enums import ErrorCode

_FORM_OVERHEAD = 64 * 1024


class UploadTooLarge(MultiPartException):
    pass


class BoundedUploadParser(MultiPartParser):
    def __init__(self, request: Request, file_limit: int) -> None:
        self.file_limit = file_limit
        self.file_bytes = 0
        # Starlette's temporary file stays in memory for all accepted files.
        self.spool_max_size = file_limit
        super().__init__(request.headers, self._stream(request), max_files=1, max_fields=8,
                         max_part_size=_FORM_OVERHEAD)

    async def _stream(self, request: Request) -> AsyncIterator[bytes]:
        total = 0
        async for chunk in request.stream():
            total += len(chunk)
            if total > self.file_limit + _FORM_OVERHEAD:
                raise UploadTooLarge("上传表单超过大小限制。")
            yield chunk

    def on_part_data(self, data: bytes, start: int, end: int) -> None:
        if self._current_part.file is not None:
            self.file_bytes += end - start
            if self.file_bytes > self.file_limit:
                raise UploadTooLarge("上传文件超过大小限制。")
        super().on_part_data(data, start, end)

    def close_files(self) -> None:
        for file in self._files_to_close_on_error:
            file.close()


class UploadRoute(APIRoute):
    def get_route_handler(self) -> Callable[[Request], Awaitable[Response]]:
        handler = super().get_route_handler()

        async def bounded(request: Request) -> Response:
            enforce_origin(request)
            if request.headers.get("content-type", "").partition(";")[0].strip().lower() != "multipart/form-data":
                raise ApiError(422, ErrorCode.VALIDATION_ERROR, "请提交 multipart/form-data 格式的单个文件。")
            parser = BoundedUploadParser(request, settings.max_upload_size_bytes)
            try:
                try:
                    # FastAPI 从同一 Request 的表单缓存绑定 UploadFile/Form 并生成 OpenAPI。
                    request._form = await parser.parse()
                except UploadTooLarge as exc:
                    raise ApiError(413, ErrorCode.INPUT_TOO_LARGE, str(exc)) from None
                except (MultiPartException, MultipartParseError, LookupError, ValueError) as exc:
                    raise ApiError(422, ErrorCode.VALIDATION_ERROR, "上传表单格式不正确。") from exc
                return await handler(request)
            finally:
                parser.close_files()

        return bounded

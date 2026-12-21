from fastapi import HTTPException, status


def http_401(value):
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=value,
    )


def http_404(value):
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail=value,
    )


def http_409(value):
    raise HTTPException(
        status_code=status.HTTP_409_CONFLICT,
        detail=value,
    )


def http_500(value):
    raise HTTPException(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        detail=value,
    )


def http_502(value):
    raise HTTPException(
        status_code=status.HTTP_502_BAD_GATEWAY,
        detail=value,
    )


def http_503(value):
    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail=value,
    )


def http_504(value):
    raise HTTPException(
        status_code=status.HTTP_504_GATEWAY_TIMEOUT,
        detail=value,
    )

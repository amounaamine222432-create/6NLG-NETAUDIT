"""NetAudit: allow report generators to be tested without Flask/TTP."""
def create_app(*args, **kwargs):
    from .app import create_app as factory
    return factory(*args, **kwargs)

__all__ = ['create_app']

import os

# The server refuses to start without a SECRET_KEY, so give the tests their own.
os.environ.setdefault("SECRET_KEY", "only-for-tests")
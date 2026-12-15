#!/bin/sh
#
# autogen.sh
#
# Create configure and makefile stuff...
#

# Git hooks should come before autoreconf. Tested with -d rather than -e so a
# worktree, where .git is a file, is skipped instead of failing. Falls back to
# a copy where the filesystem has no symlinks, such as WSL on a Windows drive.
if [ -d .git ]; then
  if [ ! -d .git/hooks ]; then
    mkdir .git/hooks || exit $?
  fi
  ln -s -f ../../commit-msg.sh .git/hooks/commit-msg 2>/dev/null ||
    cp commit-msg.sh .git/hooks/commit-msg || exit $?
fi

autoreconf --install --force --verbose


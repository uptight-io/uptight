#!/bin/sh
# Prints a one-entry debian/changelog.
# usage: makeChangelog.sh <package> <debian version> <upstream version>
#
# The entry's date is SOURCE_DATE_EPOCH when it is set (a release build:
# the commit time, so rebuilding the same tag gives the same packages),
# otherwise now.
set -eu

if [ -n "${SOURCE_DATE_EPOCH:-}" ]; then
	# GNU date takes -d @<epoch>, BSD date -r <epoch>.
	DATE=$(LC_ALL=C date -uR -d "@$SOURCE_DATE_EPOCH" 2>/dev/null || LC_ALL=C date -uR -r "$SOURCE_DATE_EPOCH")
else
	DATE=$(LC_ALL=C date -uR)
fi

echo "$1 ($2) stable; urgency=medium

  * Release $3

 -- Brandon McCarthy <brandonmc21@users.noreply.github.com>  $DATE"

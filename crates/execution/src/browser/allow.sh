#!/bin/sh
# Printed by `oath browser allow`. Read it, then run it as root: it asks nothing.
#
# This system lets bubblewrap (`bwrap`) make a sandbox, and lets nothing that bwrap runs
# make one. oath has bwrap run your agents' browser, and a browser keeps each page in a
# sandbox of its own, so there it does not start.
#
# This adds the lines below to the file the system leaves for your own additions to that
# rule, and has AppArmor read it. What bwrap itself starts at one of those four paths keeps
# what bwrap has. They are there only inside oath's sandboxes, and hold the browser and the
# three programs that start it. Nothing else changes, for a browser you start yourself
# neither.
#
# What it gives away: a program of yours that is in no sandbox could have bwrap start it at
# such a path, and so make the sandbox this system would refuse it.
#
# `oath browser allow --remove` prints what takes the lines away. Deleting them by hand is
# not enough: AppArmor may go on with what it read before.

set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C

# `allow`, or `remove` to take the lines away again.
what=allow

mark='# oath browser allow'
lines="\
allow px /run/oath/browser/steps/prlimit -> bwrap, $mark
allow px /run/oath/browser/steps/oath-landlock -> bwrap, $mark
allow px /run/oath/browser/steps/sh -> bwrap, $mark
allow px /run/oath/browser/its/oath-browser -> bwrap, $mark"

folder=/etc/apparmor.d
added=$folder/local/bwrap-userns-restrict
in_force=/sys/kernel/security/apparmor/profiles

# How the rule's own file takes your additions in, however it is written.
takes_in='^[[:space:]]*#?include([[:space:]]+if[[:space:]]+exists)?[[:space:]]*[<"]([^>"]*/)?local/bwrap-userns-restrict[>"]'

nothing_done() {
  printf 'Nothing was changed: %s\n' "$1" >&2
  said=yes
  exit 1
}

# The rule's own file, wherever its person put it, and not the copies a package or an editor
# leaves, which AppArmor passes over.
find_rules() {
  rules=
  for one in "$folder"/*; do
    case $one in *~ | *.dpkg-* | *.rpm* | *.pac* | *.orig | *.rej | *.bak | *.swp) continue ;; esac
    [ ! -L "$folder/disable/${one##*/}" ] || continue
    if [ -f "$one" ] && grep -qE "$takes_in" "$one"; then
      [ -z "$rules" ] || nothing_done "both $rules and $one hold the rule."
      rules=$one
    fi
  done
}

is_in_force() { grep -q '^unpriv_bwrap ' "$in_force" 2> /dev/null; }

# AppArmor reads the rule again, and not what it kept of it from before. Where the rule is not
# in force it is left so, and what is kept of it is written again alone.
read_again() {
  [ -n "$rules" ] || return 0
  if is_in_force; then how=--replace; else how=--skip-kernel-load; fi
  apparmor_parser "$how" --skip-read-cache --write-cache "$rules"
}

# What a program that bwrap starts at the first of those paths is held by.
label_there() {
  bwrap --unshare-user --unshare-pid --ro-bind / / --tmpfs /run --proc /proc \
    --ro-bind /bin/sh /run/oath/browser/steps/sh \
    /run/oath/browser/steps/sh -c 'read -r label < /proc/self/attr/apparmor/current; echo "$label"'
}

# However this ends: with the new file in place and read, or with all as it was.
end() {
  status=$?
  trap '' HUP INT TERM
  rm -f "$new"
  if [ "$placed" = yes ]; then
    if [ "$was_there" = yes ]; then mv -f "$old" "$file"; else rm -f "$file"; fi
    if read_again; then
      [ "$said" = yes ] || echo "Nothing was changed: it was stopped or refused." >&2
    else
      echo "$added is as it was, and AppArmor did not read it again: it says why above." >&2
    fi
    exit 1
  fi
  rm -f "$old"
  [ "$status" = 0 ] || [ "$said" = yes ] || echo "Nothing was changed: why is above." >&2
  exit "$status"
}

main() {
  said=no placed=no was_there=no
  [ "$(id -u)" = 0 ] || nothing_done "this has to be run as root, as \`sudo sh\` runs it."
  find_rules
  if [ "$what" = allow ]; then
    is_in_force || nothing_done "this system does not hold what bwrap runs."
    [ -n "$rules" ] || nothing_done "no file in $folder holds the rule and takes $added in."
  fi
  mkdir -p "${added%/*}"
  # A link is followed: what it names is changed, and the link kept.
  file=$(readlink -f "$added")
  new=$(mktemp "$file.XXXXXX")
  old=$new.old
  trap end EXIT
  trap 'exit 1' HUP INT TERM
  chmod 644 "$new"
  if [ -e "$file" ]; then
    was_there=yes
    cp -p "$file" "$old"
    cp -p "$file" "$new"
  fi

  # The file as it is, without what this wrote before, and with the lines.
  {
    if [ "$was_there" = yes ]; then grep -a -v "$mark\$" "$old" || [ $? = 1 ]; fi
    if [ "$what" = allow ]; then printf '%s\n' "$lines"; fi
  } > "$new"

  # Tried before it is in place.
  if [ -n "$rules" ]; then
    sed -E "s|$takes_in|include \"$new\"|" "$rules" |
      apparmor_parser --skip-kernel-load --skip-cache ||
      nothing_done "AppArmor does not take $added as it would be: it says why above."
  fi

  placed=yes
  mv -f "$new" "$file"
  read_again
  if [ "$what" = allow ]; then
    label=$(label_there)
    case $label in
      *unpriv_bwrap*) nothing_done "AppArmor took the lines, and holds a browser all the same: $label." ;;
    esac
  fi
  placed=no

  if [ "$what" = allow ]; then
    echo "Done: your agents' browser may make its own sandbox. \`oath doctor --environment\` tries it."
  else
    [ -s "$file" ] || [ -L "$added" ] || rm -f "$added"
    echo "Done: none of these lines is there any more."
    if is_in_force; then echo "This system holds your agents' browser, which does not start."; fi
  fi
}

main

/// Timestamps as the protocol writes and reads them (RFC 3339 with an offset).
library;

// The rules are those of the reference node's validator, step by step, so that
// the two agree on every string: digits are ASCII, the separator may be "T",
// "t" or white space, the offset may be written with or without a colon.
final RegExp _dateTimeRe = RegExp(r'^(\d{4})-(\d{2})-(\d{2})[tT\s](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(?:[zZ]|([+-])(\d{2})(?::?(\d{2}))?)$');
const List<int> _days = [0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

class _Parts {
  _Parts(this.year, this.month, this.day, this.hour, this.minute, this.second, this.millis, this.sign, this.offsetHours, this.offsetMinutes);
  final int year, month, day, hour, minute, second, millis, sign, offsetHours, offsetMinutes;
}

_Parts? _parts(String text) {
  final m = _dateTimeRe.firstMatch(text);
  if (m == null) return null;
  int n(int group) => int.parse(m.group(group)!);
  final fraction = m.group(7);
  // Milliseconds are the first three digits of the fraction; what follows is dropped, not rounded.
  final millis = fraction == null ? 0 : int.parse(fraction.padRight(3, '0').substring(0, 3));
  return _Parts(n(1), n(2), n(3), n(4), n(5), n(6), millis, m.group(8) == '-' ? -1 : 1, m.group(9) == null ? 0 : n(9), m.group(10) == null ? 0 : n(10));
}

bool _validDate(_Parts p) {
  final leapYear = p.year % 4 == 0 && (p.year % 100 != 0 || p.year % 400 == 0);
  return p.month >= 1 && p.month <= 12 && p.day >= 1 && p.day <= (p.month == 2 && leapYear ? 29 : _days[p.month]);
}

/// Whether a string is a real RFC 3339 date-time with an offset: a real
/// calendar date, a real time of day, an offset of at most 23:59, and a second
/// of 60 only as a leap second, at 23:59:60 UTC.
bool isDateTime(String text) {
  final p = _parts(text);
  if (p == null || !_validDate(p)) return false;
  if (p.offsetHours > 23 || p.offsetMinutes > 59) return false;
  if (p.hour <= 23 && p.minute <= 59 && p.second < 60) return true;
  final utcMinute = p.minute - p.sign * p.offsetMinutes;
  final utcHour = p.hour - p.sign * p.offsetHours - (utcMinute < 0 ? 1 : 0);
  return (utcHour == 23 || utcHour == -1) && (utcMinute == 59 || utcMinute == -1) && p.second < 61;
}

/// Milliseconds since the epoch for a date-time that [isDateTime] accepts, or
/// null when it names no instant a clock can be compared with (a leap second).
/// Callers treat null as "already past": nothing is kept alive by a time
/// nobody can interpret.
int? parseTime(Object? text) {
  if (text is! String || !isDateTime(text)) return null;
  final p = _parts(text)!;
  if (p.hour > 23 || p.minute > 59 || p.second > 59) return null;
  final local = DateTime.utc(p.year, p.month, p.day, p.hour, p.minute, p.second, p.millis).millisecondsSinceEpoch;
  return local - p.sign * (p.offsetHours * 60 + p.offsetMinutes) * 60000;
}

String _pad(int value, int width) => value.toString().padLeft(width, '0');

/// RFC 3339 in UTC with milliseconds, as the node writes its own timestamps.
String timestamp(int ms) {
  final t = DateTime.fromMillisecondsSinceEpoch(ms, isUtc: true);
  return '${_pad(t.year, 4)}-${_pad(t.month, 2)}-${_pad(t.day, 2)}T${_pad(t.hour, 2)}:${_pad(t.minute, 2)}:${_pad(t.second, 2)}.${_pad(t.millisecond, 3)}Z';
}

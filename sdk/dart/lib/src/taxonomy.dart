/// Category filters and sensitivity levels (spec 4.1, 4.3, 4.4, 6.2).
library;

import 'protocol_data.dart';

const Map<String, int> _rank = {'none': 0, 'low': 1, 'medium': 2, 'high': 3, 'restricted': 4};

/// The order of sensitivity levels. An unknown level ranks below every other.
int rank(Object? level) => _rank[level] ?? -1;

String topSegment(String path) => path.split('.').first;

bool isRestrictedCategory(String category) => protocolRestricted.contains(topSegment(category));

bool _atOrBelow(String category, String path) => category == path || category.startsWith('$path.');

/// Whether a filter matches a category.
///
/// - `*` matches every category except the restricted ones.
/// - `p.*` matches p and every path below it.
/// - `p` matches exactly p.
///
/// A restricted category is therefore matched only by a filter whose first segment names it.
bool filterMatches(String filter, String category) {
  if (filter == '*') return !isRestrictedCategory(category);
  if (filter.endsWith('.*')) return _atOrBelow(category, filter.substring(0, filter.length - 2));
  return category == filter;
}

/// Whether every category `inner` matches is also matched by `outer`.
bool filterCovers(String outer, String inner) {
  if (inner == '*') return outer == '*';
  final innerPath = inner.endsWith('.*') ? inner.substring(0, inner.length - 2) : inner;
  if (outer == '*') return !isRestrictedCategory(innerPath);
  if (outer.endsWith('.*')) return _atOrBelow(innerPath, outer.substring(0, outer.length - 2));
  return !inner.endsWith('.*') && inner == outer;
}

package jsinv.engine;

import java.util.List;
import java.util.Map;

/** One vulnerability database: retire.js, OSV or Snyk. */
public interface VulnSource {
    List<Map<String, Object>> vulnsFor(String component, String version);

    /** Records loaded, for the log and the report header. */
    int count();

    /** The file it came from, or null. */
    String path();
}

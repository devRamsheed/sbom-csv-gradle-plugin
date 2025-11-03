package com.ram.generator.sbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.File;
import java.io.PrintWriter;
import java.util.*;

public class SbomToCsv {

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("Usage: CsvConverter <input.json> <output.csv>");
            System.exit(1);
        }
        String sbomPath = args[0];
        String csvPath = args[1];
        ObjectMapper mapper = new ObjectMapper();
        JsonNode root = mapper.readTree(new File(sbomPath));
        // Map component bom-ref -> component data
        Map<String, JsonNode> componentsByRef = new HashMap<>();
        // Parse components
        JsonNode componentsNode = root.path("components");
        if (!componentsNode.isArray()) {
            System.err.println("No components array found in SBOM");
            System.exit(1);
        }
        for (JsonNode comp : componentsNode) {
            String bomRef = comp.path("bom-ref").asText(null);
            if (bomRef == null) {
                // fallback to name@version or some unique key
                bomRef = comp.path("name").asText("unknown") + "@" + comp.path("version").asText("");
            }
            componentsByRef.put(bomRef, comp);
        }
        // Parse dependencies: Map bom-ref -> List of bom-ref dependencies
        Map<String, List<String>> dependenciesMap = new HashMap<>();
        JsonNode dependenciesNode = root.path("dependencies");
        if (dependenciesNode.isArray()) {
            for (JsonNode dep : dependenciesNode) {
                String ref = dep.path("ref").asText(null);
                if (ref != null) {
                    List<String> deps = new ArrayList<>();
                    JsonNode dependsOnNode = dep.path("dependsOn");
                    if (dependsOnNode.isArray()) {
                        for (JsonNode d : dependsOnNode) {
                            deps.add(d.asText());
                        }
                    }
                    dependenciesMap.put(ref, deps);
                }
            }
        }
        // Prepare CSV
        try (PrintWriter writer = new PrintWriter(csvPath)) {
            writer.println("name,version,License Identifiers,Dependencies");
            for (Map.Entry<String, JsonNode> entry : componentsByRef.entrySet()) {
                JsonNode comp = entry.getValue();
                String name = comp.path("name").asText("");
                String version = comp.path("version").asText("");
                // Extract license identifiers
                List<String> licenses = new ArrayList<>();
                JsonNode licensesNode = comp.path("licenses");
                if (licensesNode.isArray()) {
                    for (JsonNode licWrapper : licensesNode) {
                        JsonNode licenseNode = licWrapper.path("license");
                        if (!licenseNode.isMissingNode()) {
                            String licId = licenseNode.path("id").asText(null);
                            if (licId == null || licId.isEmpty()) {
                                licId = licenseNode.path("name").asText("");
                            }
                            if (!licId.isEmpty()) {
                                licenses.add(licId);
                            }
                        }
                    }
                }
                String licenseStr = String.join(" | ", licenses).replaceAll(",", " "); // remove commas to not break CSV
                // Extract dependencies names
                List<String> depRefs = dependenciesMap.getOrDefault(entry.getKey(), Collections.emptyList());
                List<String> depNames = new ArrayList<>();
                for (String depRef : depRefs) {
                    JsonNode depComp = componentsByRef.get(depRef);
                    if (depComp != null) {
                        String depName = depComp.path("name").asText("");
                        if (!depName.isEmpty()) {
                            depNames.add(depName);
                        }
                    }
                }
                String depStr = String.join(" | ", depNames).replaceAll(",", " "); // remove commas to keep CSV clean
                // Escape commas and quotes in CSV fields by quoting fields containing commas or quotes
                writer.println(csvSafe(name) + "," + csvSafe(version) + "," + csvSafe(licenseStr) + "," + csvSafe(depStr));
            }
        }
        System.out.println("CSV generated at: " + csvPath);
    }


    private static String csvSafe(String value) {
        if (value.contains(",") || value.contains("\"") || value.contains("\n")) {
            // Escape quotes by doubling
            String escaped = value.replace("\"", "\"\"");
            return "\"" + escaped + "\"";
        }
        return value;
    }
}

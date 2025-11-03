package com.ram.generator.sbom;

import org.gradle.api.Plugin;
import org.gradle.api.Project;
import org.gradle.api.tasks.JavaExec;

import java.io.File;

public class SbomCsvPlugin implements Plugin<Project> {

    @Override
    public void apply(Project project) {
        project.getTasks().register("generateSbomCsv", JavaExec.class, task -> {
            task.setGroup("Reporting");
            task.setDescription("Generate CSV from CycloneDX SBOM JSON");
            File buildDir = project.getLayout().getBuildDirectory().get().getAsFile();
            String inputJson = new File(buildDir, "reports/bom.json").getAbsolutePath();
            String outputCsv = new File(buildDir, "reports/bom.csv").getAbsolutePath();
            task.getMainClass().set("com.ram.generator.sbom.SbomToCsv");
            task.setClasspath(project.getConfigurations().getByName("runtimeClasspath"));
            task.args(inputJson, outputCsv);
        });
    }
}
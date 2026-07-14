@echo off
setlocal EnableExtensions
set DIR=%~dp0
java --module-path "%DIR%that_bcfks-${project.version}-lib" --add-modules javafx.controls,javafx.fxml,javafx.graphics -cp "%DIR%that_bcfks-${project.version}.jar" com.thatbcfks.ThatBcfksApplication

# Convenience targets. The Xcode project is generated from App/project.yml.
.PHONY: engine project app test test-engine test-app clean

engine:
	scripts/build-engine.sh Release

project:
	cd App && xcodegen generate

app: project
	xcodebuild -project App/MacLocker.xcodeproj -scheme MacLocker -configuration Release -derivedDataPath build/xcode build

test-engine:
	scripts/build-engine.sh Release
	cmake --build build/engine -j
	cd build/engine && ctest --output-on-failure
	Engine/tests/run-engine-tests.sh

test: test-engine test-app

test-app: project
	xcodebuild -project App/MacLocker.xcodeproj -scheme MacLocker -derivedDataPath build/xcode test

clean:
	rm -rf build
